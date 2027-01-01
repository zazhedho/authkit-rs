use std::{net::IpAddr, sync::Arc};

use axum::{
    Extension, Router,
    extract::{FromRequestParts, Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, SET_COOKIE, USER_AGENT},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::{scope::Scope, token::RefreshToken},
    field::{normalize_email, normalize_name},
    http::{
        client_ip::ClientIp,
        error::Error,
        extract::Json,
        guard::{Authenticator, Credential, signed_in},
        response::{request_id, success, success_empty},
    },
    limit::login_pair,
    password::policy::{MAX_PASSWORD_BYTES, check},
    session::store::{ClientInfo, RefreshCheck, Rotation},
    user::{Identity, store as user_store},
};

use super::TokenReply;

#[derive(Clone, Copy)]
pub(crate) enum LimitGroup {
    Auth,
    Register,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    email: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameInput {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordInput {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshInput {
    refresh_token: String,
}

#[derive(Serialize)]
pub(super) struct ProfileReply {
    id: Uuid,
    name: String,
    email: String,
    role: String,
    permissions: Vec<String>,
}

impl From<Identity> for ProfileReply {
    fn from(identity: Identity) -> Self {
        Self {
            id: identity.user_id,
            name: identity.name,
            email: identity.email,
            role: identity.role,
            permissions: identity.permissions.into_iter().collect(),
        }
    }
}

pub(crate) fn routes(auth: &Authenticator) -> Router {
    let mut public = Router::new()
        .route(
            "/auth/login",
            post(login).route_layer(middleware::from_fn_with_state(LimitGroup::Auth, auth_limit)),
        )
        .route(
            "/auth/refresh",
            post(refresh).route_layer(middleware::from_fn_with_state(LimitGroup::Auth, auth_limit)),
        );
    if auth.web.is_some() {
        public = public.route(
            "/auth/web/login",
            post(web_login)
                .route_layer(middleware::from_fn_with_state(LimitGroup::Auth, auth_limit))
                .route_layer(middleware::from_fn(web_login_origin)),
        );
    }
    let password = Router::new()
        .route("/auth/password", put(change_password))
        .route_layer(signed_in())
        .route_layer(middleware::from_fn_with_state(LimitGroup::Auth, auth_limit));
    let protected = Router::new()
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me).put(update_me))
        .route_layer(signed_in());
    public
        .merge(password)
        .merge(protected)
        .merge(super::register::routes(auth.registration))
        .merge(crate::password::reset::routes(auth.mailer.is_some()))
}

async fn start_session(
    auth: &Authenticator,
    user_id: Uuid,
    version: i64,
    client: &ClientInfo,
) -> Result<TokenReply, Error> {
    let (session_id, refresh) = auth.sessions.create(user_id, version, client).await?;
    let access = auth.tokens.sign(user_id, session_id, version)?;
    Ok(TokenReply {
        access_token: access,
        refresh_token: refresh.to_string(),
        expires_in: auth.access_ttl.as_secs(),
    })
}

async fn login(
    Extension(auth): Extension<Arc<Authenticator>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Result<Response, Error> {
    let (user_id, version) = verify_login(&auth, ip, input).await?;
    session_reply(
        &auth,
        user_id,
        version,
        &client_info(ip, &headers),
        Credential::Bearer,
    )
    .await
}

async fn web_login_origin(
    Extension(auth): Extension<Arc<Authenticator>>,
    request: Request,
    next: Next,
) -> Result<Response, Error> {
    auth.web()?.check_origin(request.headers())?;
    Ok(next.run(request).await)
}

async fn web_login(
    Extension(auth): Extension<Arc<Authenticator>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Result<Response, Error> {
    let (user_id, version) = verify_login(&auth, ip, input).await?;
    session_reply(
        &auth,
        user_id,
        version,
        &client_info(ip, &headers),
        Credential::Cookie,
    )
    .await
}

async fn verify_login(
    auth: &Authenticator,
    ip: IpAddr,
    input: LoginInput,
) -> Result<(Uuid, i64), Error> {
    let email = normalize_email(&input.email).map_err(|error| Error::Invalid(vec![error]))?;
    let pair = login_pair(ip, &email);
    auth.limiter.reserve(&pair, Some(&email)).await?;
    // No stored password is this long; answering before the lookup shows nothing about the account.
    if input.password.len() > MAX_PASSWORD_BYTES {
        log_login_failure(None);
        return Err(Error::InvalidCredentials);
    }
    let credentials = user_store::credentials(&auth.pool, &email).await?;
    let valid = auth
        .hasher
        .verify(
            input.password,
            credentials
                .as_ref()
                .map(|credentials| credentials.password_hash.clone()),
        )
        .await?;
    let Some(credentials) = credentials else {
        log_login_failure(None);
        return Err(Error::InvalidCredentials);
    };
    if !valid {
        log_login_failure(Some(credentials.user_id));
        return Err(Error::InvalidCredentials);
    }
    auth.limiter.clear(Some(&pair), Some(&email)).await?;
    Ok((credentials.user_id, credentials.auth_version))
}

async fn session_reply(
    auth: &Authenticator,
    user_id: Uuid,
    version: i64,
    client: &ClientInfo,
    credential: Credential,
) -> Result<Response, Error> {
    match credential {
        Credential::Bearer => {
            let token = start_session(auth, user_id, version, client).await?;
            Ok(success(StatusCode::OK, token))
        }
        Credential::Cookie => {
            let web = auth.web()?;
            let (_, token) = auth.sessions.create_web(user_id, version, client).await?;
            Ok(cookie_reply(web.set_cookie(&token)?))
        }
    }
}

fn cookie_reply(cookie: HeaderValue) -> Response {
    let mut response = success_empty();
    response.headers_mut().insert(SET_COOKIE, cookie);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn refresh(
    Extension(auth): Extension<Arc<Authenticator>>,
    Json(input): Json<RefreshInput>,
) -> Result<Response, Error> {
    let token = RefreshToken::parse(&input.refresh_token).ok_or(Error::Unauthorized)?;
    match auth.sessions.check_refresh(&token).await? {
        RefreshCheck::Valid => {}
        RefreshCheck::Missing => return Err(Error::Unauthorized),
        RefreshCheck::Replayed(user_id) => {
            log_refresh_reuse(user_id);
            return Err(Error::Unauthorized);
        }
    }
    let session = auth
        .sessions
        .get(token.sid)
        .await?
        .ok_or(Error::Unauthorized)?;
    let identity = user_store::identity(&auth.pool, session.user_id).await?;
    if identity
        .as_ref()
        .is_none_or(|identity| identity.auth_version != session.ver)
    {
        auth.sessions.delete(session.user_id, session.id).await?;
        return Err(Error::Unauthorized);
    }
    match auth.sessions.rotate(&token).await? {
        Rotation::Rotated(refresh) => {
            let access = auth.tokens.sign(session.user_id, session.id, session.ver)?;
            Ok(success(
                StatusCode::OK,
                TokenReply {
                    access_token: access,
                    refresh_token: refresh.to_string(),
                    expires_in: auth.access_ttl.as_secs(),
                },
            ))
        }
        Rotation::Replayed => {
            log_refresh_reuse(Some(session.user_id));
            Err(Error::Unauthorized)
        }
        Rotation::Missing => Err(Error::Unauthorized),
    }
}

async fn logout(
    Extension(auth): Extension<Arc<Authenticator>>,
    Extension(credential): Extension<Credential>,
    scope: Scope,
) -> Result<Response, Error> {
    auth.sessions
        .delete(scope.user_id, scope.session_id)
        .await?;
    match credential {
        Credential::Bearer => Ok(success_empty()),
        Credential::Cookie => Ok(cookie_reply(auth.web()?.clear_cookie())),
    }
}

async fn me(scope: Scope) -> Response {
    success(StatusCode::OK, ProfileReply::from_scope(scope))
}

async fn update_me(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Json(input): Json<NameInput>,
) -> Result<Response, Error> {
    let name = normalize_name(&input.name).map_err(|error| Error::Invalid(vec![error]))?;
    if !user_store::update_name(&auth.pool, scope.user_id, &name).await? {
        return Err(Error::Unauthorized);
    }
    let identity = user_store::identity(&auth.pool, scope.user_id)
        .await?
        .ok_or(Error::Unauthorized)?;
    Ok(success(StatusCode::OK, ProfileReply::from(identity)))
}

async fn change_password(
    Extension(auth): Extension<Arc<Authenticator>>,
    Extension(credential): Extension<Credential>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    scope: Scope,
    Json(input): Json<PasswordInput>,
) -> Result<Response, Error> {
    check(
        "new_password",
        &input.new_password,
        &scope.name,
        &scope.email,
    )
    .map_err(|error| Error::Invalid(vec![error]))?;
    if input.new_password == input.current_password {
        return Err(Error::Invalid(vec![
            crate::field::FieldError::invalid_format(
                "new_password",
                "must differ from the current password",
            ),
        ]));
    }

    let pair = format!("password:{}", scope.user_id);
    auth.limiter.reserve(&pair, None).await?;
    let credentials = user_store::credentials(&auth.pool, &scope.email)
        .await?
        .filter(|credentials| {
            credentials.user_id == scope.user_id && credentials.auth_version == scope.auth_version
        })
        .ok_or(Error::Unauthorized)?;
    if !auth
        .hasher
        .verify(input.current_password, Some(credentials.password_hash))
        .await?
    {
        return Err(Error::Invalid(vec![
            crate::field::FieldError::invalid_format("current_password", "is incorrect"),
        ]));
    }
    let password_hash = auth.hasher.hash(input.new_password).await?;
    let Some(version) = user_store::set_password(
        &auth.pool,
        scope.user_id,
        scope.auth_version,
        &password_hash,
    )
    .await?
    else {
        return Err(Error::Unauthorized);
    };
    tracing::info!(
        log_id = %request_id(),
        user_id = %scope.user_id,
        "password changed"
    );
    auth.sessions.delete_all(scope.user_id, None).await?;
    auth.limiter.clear(Some(&pair), None).await?;
    session_reply(
        &auth,
        scope.user_id,
        version,
        &client_info(ip, &headers),
        credential,
    )
    .await
}

pub(crate) async fn auth_limit(
    State(group): State<LimitGroup>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let ClientIp(ip) = match ClientIp::from_request_parts(&mut parts, &()).await {
        Ok(client) => client,
        Err(response) => return response,
    };
    let Some(auth) = parts.extensions.get::<Arc<Authenticator>>().cloned() else {
        return Error::Internal(Box::new(std::io::Error::other("auth layer is missing")))
            .into_response();
    };
    let (group, limit) = match group {
        LimitGroup::Auth => ("auth", auth.auth_per_minute),
        LimitGroup::Register => ("register", auth.register_per_minute),
    };
    if let Err(error) = auth.limiter.per_minute(group, ip, limit).await {
        return error.into_response();
    }
    next.run(Request::from_parts(parts, body)).await
}

fn client_info(ip: IpAddr, headers: &HeaderMap) -> ClientInfo {
    ClientInfo {
        ip,
        user_agent: headers
            .get(USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    }
}

fn log_login_failure(user_id: Option<Uuid>) {
    if let Some(user_id) = user_id {
        tracing::warn!(log_id = %request_id(), user_id = %user_id, "login failed");
    } else {
        tracing::warn!(log_id = %request_id(), "login failed");
    }
}

fn log_refresh_reuse(user_id: Option<Uuid>) {
    if let Some(user_id) = user_id {
        tracing::warn!(log_id = %request_id(), user_id = %user_id, "refresh token reuse");
    } else {
        tracing::warn!(log_id = %request_id(), "refresh token reuse");
    }
}

impl ProfileReply {
    fn from_scope(scope: Scope) -> Self {
        Self {
            id: scope.user_id,
            name: scope.name,
            email: scope.email,
            role: scope.role,
            permissions: scope.permissions.into_iter().collect(),
        }
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use std::{error::Error as StdError, net::IpAddr, sync::Arc};

    use axum::{
        Router,
        http::{HeaderValue, Method, StatusCode, header::AUTHORIZATION},
    };
    use redis::aio::{ConnectionManager, ConnectionManagerConfig};
    use sqlx::PgPool;
    use uuid::Uuid;

    use super::start_session;
    use crate::{
        auth::token::Tokens,
        config::{Config, Registration},
        http::{
            guard::{AuthLayer, Authenticator},
            testing::{ID, request, send},
        },
        limit::Limiter,
        password::hasher::Hasher,
        role::USER,
        session::{
            handler,
            store::{ClientInfo, Sessions},
        },
    };

    type TestResult = Result<(), Box<dyn StdError + Send + Sync>>;

    async fn redis() -> Result<ConnectionManager, Box<dyn StdError + Send + Sync>> {
        let url = std::env::var("AUTHKIT_TEST_REDIS_URL")?;
        let client = redis::Client::open(url.as_str())?;
        Ok(client
            .get_connection_manager_with_config(
                ConnectionManagerConfig::new()
                    .set_response_timeout(Some(std::time::Duration::from_secs(30))),
            )
            .await?)
    }

    #[sqlx::test(migrations = false)]
    async fn login_racing_password_change_leaves_old_version_tokens_rejected(
        pool: PgPool,
    ) -> TestResult {
        crate::migrate(&pool).await?;
        let redis = redis().await?;
        let mut config = Config::new(
            format!("authkit-login-race-{}", Uuid::new_v4()),
            "login-race-test-secret-long-enough-for-hs256",
        );
        config.registration = Registration::Closed;
        let user_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, name, email, password_hash, role_id)
             VALUES ($1, 'Race Owner', 'race-owner@example.test', 'test-hash', $2)",
        )
        .bind(user_id)
        .bind(USER)
        .execute(&pool)
        .await?;
        let credentials = crate::user::store::credentials(&pool, "race-owner@example.test")
            .await?
            .ok_or("race user was not inserted")?;
        let tokens =
            Tokens::new(&config).map_err(|_| std::io::Error::other("token setup failed"))?;
        let sessions = Sessions::new(&config, redis.clone());
        let authenticator = Arc::new(Authenticator::new(
            &config,
            tokens,
            sessions,
            pool.clone(),
            Hasher::new(4),
            Limiter::new(&config, redis),
            None,
        ));
        let client = ClientInfo {
            ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            user_agent: "login race test".to_owned(),
        };
        sqlx::query("UPDATE users SET auth_version = auth_version + 1 WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await?;
        let stale = start_session(&authenticator, user_id, credentials.auth_version, &client)
            .await
            .map_err(|_| std::io::Error::other("stale session creation failed"))?;
        let current = start_session(
            &authenticator,
            user_id,
            credentials.auth_version + 1,
            &client,
        )
        .await
        .map_err(|_| std::io::Error::other("current session creation failed"))?;

        let app = Router::new()
            .nest(
                "/api",
                super::routes(&authenticator).merge(handler::routes()),
            )
            .layer(AuthLayer::new(Arc::clone(&authenticator)));
        let mut http_request = request(Method::GET, "/api/auth/me", Some(ID), "");
        http_request.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", stale.access_token))?,
        );
        assert_eq!(
            send(&app, http_request).await.status,
            StatusCode::UNAUTHORIZED
        );

        let mut http_request = request(Method::GET, "/api/auth/sessions", Some(ID), "");
        http_request.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", current.access_token))?,
        );
        let sessions = send(&app, http_request).await;
        assert_eq!(sessions.status, StatusCode::OK);
        assert_eq!(sessions.body["data"].as_array().map(Vec::len), Some(1));
        Ok(())
    }
}
