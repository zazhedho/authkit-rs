use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::extract::Request;
use axum::http::{HeaderMap, Method, header::AUTHORIZATION, request::Parts};
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use sqlx::PgPool;
use tower::{Layer, Service};

use crate::auth::{scope::Scope, token::Tokens};
use crate::config::{Config, Registration};
use crate::http::{
    error::{Error, error_chain},
    extract::{request_log_id, with_request_log_id},
    response::request_id,
    web::Web,
};
use crate::user::store as user_store;
use crate::{
    limit::Limiter,
    mail::{Jobs, Mailer},
    otp::Otp,
    password::hasher::Hasher,
    session::store::Sessions,
};

const FORBIDDEN_MESSAGE: &str = "The account lacks this permission";

#[derive(Clone)]
pub struct AuthLayer {
    authenticator: Arc<Authenticator>,
}

#[derive(Clone)]
pub struct Guard {
    requirement: Requirement,
}

#[derive(Clone, Copy)]
enum Requirement {
    SignedIn,
    Permission(&'static str, &'static str),
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Credential {
    Bearer,
    Cookie,
}

pub(crate) struct Authenticator {
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) tokens: Tokens,
    pub(crate) sessions: Sessions,
    pub(crate) pool: PgPool,
    pub(crate) hasher: Hasher,
    pub(crate) limiter: Limiter,
    pub(crate) otp: Otp,
    pub(crate) mailer: Option<Arc<dyn Mailer>>,
    pub(crate) jobs: Jobs,
    pub(crate) registration: Registration,
    pub(crate) access_ttl: Duration,
    pub(crate) auth_per_minute: u32,
    pub(crate) register_per_minute: u32,
    pub(crate) otp_ttl: Duration,
    pub(crate) reset_ttl: Duration,
    pub(crate) resend_cooldown: Duration,
    pub(crate) password_reset_url: Option<String>,
    pub(crate) web: Option<Web>,
    #[cfg(feature = "testing")]
    test_mode: Option<TestMode>,
}

#[cfg(feature = "testing")]
enum TestMode {
    SignedOut,
    SignedIn(Scope),
}

#[derive(Clone)]
struct CheckedScope(Scope);

impl AuthLayer {
    pub(crate) fn new(authenticator: Arc<Authenticator>) -> Self {
        Self { authenticator }
    }
}

impl Authenticator {
    pub(crate) fn new(
        config: &Config,
        tokens: Tokens,
        sessions: Sessions,
        pool: PgPool,
        hasher: Hasher,
        limiter: Limiter,
        mailer: Option<Arc<dyn Mailer>>,
    ) -> Self {
        let otp = Otp::new(tokens.otp_key());
        Self {
            trusted_proxies: config.trusted_proxies.clone(),
            tokens,
            sessions,
            pool,
            hasher,
            limiter,
            otp,
            mailer,
            jobs: Jobs::new(),
            registration: config.registration,
            access_ttl: config.access_ttl,
            auth_per_minute: config.limits.auth_per_minute,
            register_per_minute: config.limits.register_per_minute,
            otp_ttl: config.otp_ttl,
            reset_ttl: config.reset_ttl,
            resend_cooldown: config.resend_cooldown,
            password_reset_url: config.password_reset_url.clone(),
            web: None,
            #[cfg(feature = "testing")]
            test_mode: None,
        }
    }

    #[cfg(feature = "testing")]
    pub(crate) fn set_test_scope(&mut self, scope: Option<Scope>) {
        self.test_mode = Some(match scope {
            Some(scope) => TestMode::SignedIn(scope),
            None => TestMode::SignedOut,
        });
    }

    pub(crate) fn web(&self) -> Result<&Web, Error> {
        self.web.as_ref().ok_or(Error::Unauthorized)
    }

    pub(crate) async fn authenticate(&self, parts: &Parts) -> Result<(Scope, Credential), Error> {
        #[cfg(feature = "testing")]
        if let Some(mode) = &self.test_mode {
            return match mode {
                TestMode::SignedOut => Err(Error::Unauthorized),
                TestMode::SignedIn(scope) => Ok((scope.clone(), Credential::Bearer)),
            };
        }

        let headers = &parts.headers;
        let (session, credential) = if headers.contains_key(AUTHORIZATION) {
            let token = bearer_token(headers).ok_or(Error::Unauthorized)?;
            let claims = self.tokens.verify(token).ok_or(Error::Unauthorized)?;
            let session = self
                .sessions
                .get(claims.sid)
                .await?
                .ok_or(Error::Unauthorized)?;
            if session.user_id != claims.sub || session.ver != claims.ver {
                return Err(Error::Unauthorized);
            }
            (session, Credential::Bearer)
        } else {
            let web = self.web()?;
            let token = web.token(headers).ok_or(Error::Unauthorized)?;
            if !matches!(parts.method, Method::GET | Method::HEAD) {
                web.check_origin(headers)?;
            }
            let session = self
                .sessions
                .get_web(&token)
                .await?
                .ok_or(Error::Unauthorized)?;
            (session, Credential::Cookie)
        };
        let identity = user_store::identity(&self.pool, session.user_id)
            .await?
            .ok_or(Error::Unauthorized)?;
        if identity.auth_version != session.ver {
            return Err(Error::Unauthorized);
        }

        match credential {
            Credential::Cookie => self.sessions.touch_web(&session).await?,
            Credential::Bearer => {
                if let Err(error) = self.sessions.touch(&session).await {
                    tracing::warn!(
                        log_id = %request_id(),
                        error = %error_chain(&error),
                        "session activity update failed"
                    );
                }
            }
        }
        Ok((Scope::from_identity(identity, session.id), credential))
    }
}

pub(crate) async fn from_parts(parts: &mut Parts) -> Result<Scope, Error> {
    let authenticator = parts
        .extensions
        .get::<Arc<Authenticator>>()
        .cloned()
        .ok_or_else(|| internal("auth layer is missing"))?;
    if let Some(scope) = parts.extensions.get::<CheckedScope>() {
        return Ok(scope.0.clone());
    }

    let (scope, credential) = authenticator.authenticate(parts).await?;
    parts.extensions.insert(credential);
    parts.extensions.insert(CheckedScope(scope.clone()));
    Ok(scope)
}

fn internal(message: &'static str) -> Error {
    Error::Internal(Box::new(std::io::Error::other(message)))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let mut parts = value.to_str().ok()?.split_ascii_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    (scheme.eq_ignore_ascii_case("bearer") && parts.next().is_none()).then_some(token)
}

pub fn signed_in() -> Guard {
    Guard {
        requirement: Requirement::SignedIn,
    }
}

pub fn can(resource: &'static str, action: &'static str) -> Guard {
    Guard {
        requirement: Requirement::Permission(resource, action),
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            authenticator: Arc::clone(&self.authenticator),
        }
    }
}

impl<S> Layer<S> for Guard {
    type Service = GuardService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GuardService {
            inner,
            requirement: self.requirement,
        }
    }
}

#[derive(Clone)]
pub struct AuthService<S> {
    inner: S,
    authenticator: Arc<Authenticator>,
}

impl<S> Service<Request> for AuthService<S>
where
    S: Service<Request, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        let id = request_log_id(request.headers());
        request
            .extensions_mut()
            .insert(Arc::clone(&self.authenticator));
        let future = self.inner.call(request);
        Box::pin(async move { with_request_log_id(id, future).await })
    }
}

#[derive(Clone)]
pub struct GuardService<S> {
    inner: S,
    requirement: Requirement,
}

impl<S> Service<Request> for GuardService<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let replacement = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, replacement);
        let requirement = self.requirement;

        Box::pin(async move {
            let id = request_log_id(request.headers());
            let (mut parts, body) = request.into_parts();
            with_request_log_id(id, async move {
                let scope = match from_parts(&mut parts).await {
                    Ok(scope) => scope,
                    Err(error) => return Ok(error.into_response()),
                };
                if let Requirement::Permission(resource, action) = requirement
                    && !scope.has(resource, action)
                {
                    return Ok(Error::Forbidden(FORBIDDEN_MESSAGE).into_response());
                }
                inner.call(Request::from_parts(parts, body)).await
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        error::Error as StdError,
        future::{Ready, ready},
        io,
        net::{IpAddr, Ipv4Addr, TcpListener},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context as TaskContext, Poll},
        time::Duration,
    };

    use axum::{
        Router,
        extract::State,
        http::{HeaderValue, Method, Request, StatusCode, header::AUTHORIZATION},
        middleware::{self, Next},
        response::{IntoResponse, Response},
        routing::get,
    };
    use redis::aio::ConnectionManagerConfig;
    use serde_json::json;
    use sqlx::PgPool;
    use tower::Service;
    #[cfg(feature = "testing")]
    use tower::{Layer, ServiceExt};
    use uuid::Uuid;

    #[cfg(feature = "testing")]
    use super::Requirement;
    use super::{Guard, can, signed_in};
    use crate::{
        Config, Kit, Registration, Scope,
        auth::token::Tokens,
        http::testing::{ID, request, send},
        role::{SUPERADMIN, USER},
        session::store::{ClientInfo, Sessions},
    };

    type TestResult = Result<(), Box<dyn StdError + Send + Sync>>;

    struct Context {
        pool: PgPool,
        kit: Kit,
        tokens: Tokens,
        sessions: Sessions,
    }

    async fn context(pool: PgPool) -> Result<Context, Box<dyn StdError + Send + Sync>> {
        crate::migrate(&pool).await?;
        let url = std::env::var("AUTHKIT_TEST_REDIS_URL")?;
        let client = redis::Client::open(url.as_str())?;
        let redis = client
            .get_connection_manager_with_config(
                ConnectionManagerConfig::new().set_response_timeout(Some(Duration::from_secs(30))),
            )
            .await?;
        let mut config = Config::new(
            format!("authkit-guard-{}", Uuid::now_v7()),
            "guard-test-secret-long-enough-for-hs256",
        );
        config.registration = Registration::Closed;
        let tokens = Tokens::new(&config).map_err(|_| io::Error::other("token setup failed"))?;
        let sessions = Sessions::new(&config, redis.clone());
        let kit = Kit::new(config, pool.clone(), redis, None)?;
        Ok(Context {
            pool,
            kit,
            tokens,
            sessions,
        })
    }

    async fn insert_user(pool: &PgPool, role_id: Uuid, email: &str) -> Result<Uuid, sqlx::Error> {
        let user_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, name, email, password_hash, role_id)
             VALUES ($1, 'Guard Test', $2, 'test-hash', $3)",
        )
        .bind(user_id)
        .bind(email)
        .bind(role_id)
        .execute(pool)
        .await?;
        Ok(user_id)
    }

    async fn session_token(
        context: &Context,
        user_id: Uuid,
        version: i64,
    ) -> Result<(Uuid, String), Box<dyn StdError + Send + Sync>> {
        let (session_id, _) = context
            .sessions
            .create(
                user_id,
                version,
                &ClientInfo {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    user_agent: "guard test".to_owned(),
                },
            )
            .await
            .map_err(|_| io::Error::other("session setup failed"))?;
        let token = context
            .tokens
            .sign(user_id, session_id, version)
            .map_err(|_| io::Error::other("token signing failed"))?;
        Ok((session_id, token))
    }

    fn guarded_route(kit: &Kit, guard: Guard) -> Router {
        Router::new()
            .route(
                "/",
                get(|_: Scope| async { StatusCode::OK }).route_layer(guard),
            )
            .layer(kit.layer())
    }

    fn auth_request(token: &str, scheme: &str) -> Request<axum::body::Body> {
        auth_request_at("/", token, scheme)
    }

    fn auth_request_at(path: &'static str, token: &str, scheme: &str) -> Request<axum::body::Body> {
        let mut request = request(Method::GET, path, Some(ID), "");
        if let Ok(value) = HeaderValue::from_str(&format!("{scheme} {token}")) {
            request.headers_mut().insert(AUTHORIZATION, value);
        }
        request
    }

    async fn grant_permission(
        pool: &PgPool,
        role_id: Uuid,
        resource: &str,
        action: &str,
    ) -> Result<(), sqlx::Error> {
        let permission_id = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO permissions (id, resource, action, description)
             VALUES ($1, $2, $3, 'Guard test permission')
             ON CONFLICT (resource, action) DO UPDATE SET description = EXCLUDED.description
             RETURNING id",
        )
        .bind(Uuid::now_v7())
        .bind(resource)
        .bind(action)
        .fetch_one(pool)
        .await?;
        sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id)
             VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(role_id)
        .bind(permission_id)
        .execute(pool)
        .await?;
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn bearer_header_is_single_and_case_insensitive(pool: PgPool) -> TestResult {
        let context = context(pool).await?;
        let user = insert_user(&context.pool, USER, "bearer@example.test").await?;
        let (_, token) = session_token(&context, user, 0).await?;
        let app = guarded_route(&context.kit, signed_in());

        let missing = send(&app, request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
        assert_eq!(missing.body["log_id"], json!(ID));
        assert_eq!(
            send(&app, auth_request("invalid", "Bearer")).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&app, auth_request(&token, "bearer")).await.status,
            StatusCode::OK
        );

        let mut duplicate = auth_request(&token, "Bearer");
        duplicate.headers_mut().append(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer second-token"),
        );
        assert_eq!(send(&app, duplicate).await.status, StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn current_permissions_apply_next_request_and_superadmin_id_bypasses_them(
        pool: PgPool,
    ) -> TestResult {
        let context = context(pool).await?;
        let user = insert_user(&context.pool, USER, "permission@example.test").await?;
        let (_, token) = session_token(&context, user, 0).await?;
        let app = guarded_route(&context.kit, can("orders", "view"));
        let request = || auth_request(&token, "Bearer");

        let denied = send(&app, request()).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        assert_eq!(denied.body["log_id"], json!(ID));
        assert_eq!(
            denied.body["error"][0]["message"],
            "The account lacks this permission"
        );
        grant_permission(&context.pool, USER, "orders", "view").await?;
        assert_eq!(send(&app, request()).await.status, StatusCode::OK);

        let superadmin = insert_user(&context.pool, SUPERADMIN, "superadmin@example.test").await?;
        let (_, token) = session_token(&context, superadmin, 0).await?;
        assert_eq!(
            send(&app, auth_request(&token, "Bearer")).await.status,
            StatusCode::OK
        );
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn deleted_sessions_users_and_old_auth_versions_are_rejected(pool: PgPool) -> TestResult {
        let context = context(pool).await?;
        let app = guarded_route(&context.kit, signed_in());

        let removed_session_user =
            insert_user(&context.pool, USER, "removed-session@example.test").await?;
        let (session_id, token) = session_token(&context, removed_session_user, 0).await?;
        assert_eq!(
            send(&app, auth_request(&token, "Bearer")).await.status,
            StatusCode::OK
        );
        context
            .sessions
            .delete(removed_session_user, session_id)
            .await
            .map_err(|_| io::Error::other("session delete failed"))?;
        assert_eq!(
            send(&app, auth_request(&token, "Bearer")).await.status,
            StatusCode::UNAUTHORIZED
        );

        let version_user = insert_user(&context.pool, USER, "version@example.test").await?;
        let (_, token) = session_token(&context, version_user, 0).await?;
        sqlx::query("UPDATE users SET auth_version = auth_version + 1 WHERE id = $1")
            .bind(version_user)
            .execute(&context.pool)
            .await?;
        assert_eq!(
            send(&app, auth_request(&token, "Bearer")).await.status,
            StatusCode::UNAUTHORIZED
        );

        let deleted_user = insert_user(&context.pool, USER, "deleted@example.test").await?;
        let (_, token) = session_token(&context, deleted_user, 0).await?;
        sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
            .bind(deleted_user)
            .execute(&context.pool)
            .await?;
        assert_eq!(
            send(&app, auth_request(&token, "Bearer")).await.status,
            StatusCode::UNAUTHORIZED
        );

        let owner = insert_user(&context.pool, USER, "owner@example.test").await?;
        let other = insert_user(&context.pool, USER, "other@example.test").await?;
        let (session_id, _) = session_token(&context, owner, 0).await?;
        let wrong_subject = context
            .tokens
            .sign(other, session_id, 0)
            .map_err(|_| io::Error::other("token signing failed"))?;
        assert_eq!(
            send(&app, auth_request(&wrong_subject, "Bearer"))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );

        let version_mismatch_user =
            insert_user(&context.pool, USER, "session-version@example.test").await?;
        sqlx::query("UPDATE users SET auth_version = 1 WHERE id = $1")
            .bind(version_mismatch_user)
            .execute(&context.pool)
            .await?;
        let (session_id, _) = session_token(&context, version_mismatch_user, 0).await?;
        let session_version_mismatch = context
            .tokens
            .sign(version_mismatch_user, session_id, 1)
            .map_err(|_| io::Error::other("token signing failed"))?;
        assert_eq!(
            send(&app, auth_request(&session_version_mismatch, "Bearer"))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        Ok(())
    }

    #[cfg(feature = "testing")]
    #[sqlx::test(migrations = false)]
    async fn preloaded_public_scope_does_not_authenticate_a_request(pool: PgPool) -> TestResult {
        let context = context(pool).await?;
        let app = Router::new()
            .route(
                "/signed-in",
                get(|| async { StatusCode::OK }).route_layer(signed_in()),
            )
            .route(
                "/can",
                get(|_: Scope| async { StatusCode::OK }).route_layer(can("orders", "view")),
            )
            .route("/scope", get(|_: Scope| async { StatusCode::OK }))
            .layer(context.kit.layer());
        let scope = Scope::for_test(&[("orders", "view")]);

        for path in ["/signed-in", "/can", "/scope"] {
            let mut request = request(Method::GET, path, Some(ID), "");
            request.extensions_mut().insert(scope.clone());
            assert_eq!(send(&app, request).await.status, StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn database_failure_is_500_and_public_routes_stay_open(pool: PgPool) -> TestResult {
        let context = context(pool.clone()).await?;
        let user = insert_user(&pool, USER, "database@example.test").await?;
        let (_, token) = session_token(&context, user, 0).await?;
        let app = Router::new()
            .route(
                "/private",
                get(|_: Scope| async { StatusCode::OK }).route_layer(signed_in()),
            )
            .route("/public", get(|| async { StatusCode::OK }))
            .layer(context.kit.layer());
        pool.close().await;

        assert_eq!(
            send(&app, auth_request_at("/private", &token, "Bearer"))
                .await
                .status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            send(&app, request(Method::GET, "/public", Some(ID), ""))
                .await
                .status,
            StatusCode::OK
        );
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn redis_failure_is_503_and_public_routes_stay_open(pool: PgPool) -> TestResult {
        crate::migrate(&pool).await?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        drop(listener);
        let client = redis::Client::open(format!("redis://{address}/0"))?;
        let redis = client.get_connection_manager_lazy(
            ConnectionManagerConfig::new()
                .set_connection_timeout(Some(Duration::from_millis(100)))
                .set_response_timeout(Some(Duration::from_millis(200)))
                .set_number_of_retries(0),
        )?;
        let mut config = Config::new(
            format!("authkit-redis-down-{}", Uuid::now_v7()),
            "guard-test-secret-long-enough-for-hs256",
        );
        config.registration = Registration::Closed;
        let tokens = Tokens::new(&config).map_err(|_| io::Error::other("token setup failed"))?;
        let kit = Kit::new(config, pool, redis, None)?;
        let token = tokens
            .sign(Uuid::new_v4(), Uuid::new_v4(), 0)
            .map_err(|_| io::Error::other("token signing failed"))?;
        let app = Router::new()
            .route(
                "/private",
                get(|_: Scope| async { StatusCode::OK }).route_layer(signed_in()),
            )
            .route("/public", get(|| async { StatusCode::OK }))
            .layer(kit.layer());

        assert_eq!(
            send(&app, auth_request_at("/private", &token, "Bearer"))
                .await
                .status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            send(&app, request(Method::GET, "/public", Some(ID), ""))
                .await
                .status,
            StatusCode::OK
        );
        Ok(())
    }

    #[derive(Clone)]
    struct RemoveSession {
        sessions: Sessions,
        user_id: Uuid,
        session_id: Uuid,
    }

    async fn remove_session(
        State(state): State<RemoveSession>,
        request: Request<axum::body::Body>,
        next: Next,
    ) -> Response {
        match state.sessions.delete(state.user_id, state.session_id).await {
            Ok(_) => next.run(request).await,
            Err(error) => error.into_response(),
        }
    }

    #[sqlx::test(migrations = false)]
    async fn identity_is_checked_once_and_cached_for_the_rest_of_the_request(
        pool: PgPool,
    ) -> TestResult {
        let context = context(pool).await?;
        let user = insert_user(&context.pool, USER, "cache@example.test").await?;
        grant_permission(&context.pool, USER, "orders", "view").await?;
        let (session_id, token) = session_token(&context, user, 0).await?;
        let remove = RemoveSession {
            sessions: context.sessions.clone(),
            user_id: user,
            session_id,
        };
        let app = Router::new()
            .route(
                "/",
                get(|_: Scope| async { StatusCode::OK })
                    .layer(can("orders", "view"))
                    .layer::<_, Infallible>(middleware::from_fn_with_state(remove, remove_session))
                    .layer(signed_in()),
            )
            .layer(context.kit.layer());

        assert_eq!(
            send(&app, auth_request(&token, "Bearer")).await.status,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, auth_request(&token, "Bearer")).await.status,
            StatusCode::UNAUTHORIZED
        );
        Ok(())
    }

    #[derive(Clone)]
    struct ReadinessService {
        ready: bool,
        called_ready: Arc<AtomicBool>,
    }

    impl Service<Request<axum::body::Body>> for ReadinessService {
        type Response = Response;
        type Error = Infallible;
        type Future = Ready<Result<Response, Infallible>>;

        fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
            self.ready = true;
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: Request<axum::body::Body>) -> Self::Future {
            self.called_ready.store(self.ready, Ordering::Relaxed);
            ready(Ok(StatusCode::OK.into_response()))
        }
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn guard_calls_the_inner_service_instance_that_was_polled_ready() {
        let kit = Kit::for_test(Some(Scope::for_test(&[])));
        let called_ready = Arc::new(AtomicBool::new(false));
        let service = kit.layer().layer(
            Guard {
                requirement: Requirement::SignedIn,
            }
            .layer(ReadinessService {
                ready: false,
                called_ready: Arc::clone(&called_ready),
            }),
        );
        let response = service
            .oneshot(request(Method::GET, "/", Some(ID), ""))
            .await
            .unwrap_or_else(|never| match never {});

        assert_eq!(response.status(), StatusCode::OK);
        assert!(called_ready.load(Ordering::Relaxed));
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn signed_out_test_kit_rejects_a_token_signed_with_the_test_secret() -> TestResult {
        let kit = Kit::for_test(None);
        let config = Config::new("authkit-test", "authkit-test-secret-long-enough-000");
        let tokens = Tokens::new(&config).map_err(|_| io::Error::other("token setup failed"))?;
        let token = tokens
            .sign(Uuid::new_v4(), Uuid::new_v4(), 0)
            .map_err(|_| io::Error::other("token signing failed"))?;
        let app = Router::new()
            .route(
                "/",
                get(|_: Scope| async { StatusCode::OK }).route_layer(signed_in()),
            )
            .layer(kit.layer());
        let mut request = request(Method::GET, "/", Some(ID), "");
        request.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}"))?,
        );

        assert_eq!(send(&app, request).await.status, StatusCode::UNAUTHORIZED);
        Ok(())
    }
}
