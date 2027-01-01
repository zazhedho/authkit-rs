mod common;

use std::time::Duration;

use authkit::{Config, Kit, role::USER};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{
        Method, Request, StatusCode,
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderMap, HeaderName, ORIGIN,
            SET_COOKIE, WWW_AUTHENTICATE,
        },
    },
};
use common::TestResult;
use redis::{IntoConnectionInfo, aio::ConnectionManagerConfig};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

type TestError = Box<dyn std::error::Error + Send + Sync>;

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    raw_body: String,
}

const ORIGIN_URL: &str = "https://keelwatch.imyourz.com";
const WRONG_ORIGIN: &str = "https://other.imyourz.com";
const EMAIL: &str = "browser@example.test";
const PASSWORD: &str = "Strong@Pass9";
const NEW_PASSWORD: &str = "Better@Pass8";
const BASE_LOGIN: &str = "/auth/login";
const WEB_LOGIN: &str = "/auth/web/login";
const PROFILE: &str = "/auth/me";
const LOGOUT: &str = "/auth/logout";
const CHANGE_PASSWORD: &str = "/auth/password";

fn web_config() -> Config {
    let mut config = common::config();
    config.web_origin = Some(ORIGIN_URL.to_owned());
    config
}

fn app(kit: &Kit) -> Router {
    kit.routes().layer(kit.layer())
}

async fn setup(pool: &PgPool, config: Config) -> Result<Kit, TestError> {
    authkit::migrate(pool).await?;
    let kit = Kit::new(config, pool.clone(), common::redis().await?, None)?;
    common::account(&kit, pool, "Browser Owner", EMAIL, USER).await?;
    Ok(kit)
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(HeaderName, &str)],
    body: &str,
) -> Result<Reply, TestError> {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(name, *value);
    }
    let mut request = request
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))?;
    request
        .extensions_mut()
        .insert(ConnectInfo(common::address([192, 0, 2, 73])));
    let response = app.clone().oneshot(request).await?;
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await?;
    let raw_body = std::str::from_utf8(&bytes)?.to_owned();
    let body = if raw_body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&raw_body).map_err(|_| "response body is not valid JSON")?
    };
    Ok(Reply {
        status: parts.status,
        headers: parts.headers,
        body,
        raw_body,
    })
}

async fn login(
    app: &Router,
    path: &str,
    origin: Option<&str>,
    email: &str,
    password: &str,
) -> Result<Reply, TestError> {
    let headers: Vec<_> = origin.into_iter().map(|origin| (ORIGIN, origin)).collect();
    let body = json!({"email": email, "password": password}).to_string();
    send(app, Method::POST, path, &headers, &body).await
}

async fn web_login(app: &Router, password: &str) -> Result<String, TestError> {
    cookie_from(&login(app, WEB_LOGIN, Some(ORIGIN_URL), EMAIL, password).await?)
}

async fn bearer_login(app: &Router) -> Result<String, TestError> {
    let reply = login(app, BASE_LOGIN, None, EMAIL, PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::OK);
    authorization_from(&reply)
}

fn authorization_from(reply: &Reply) -> Result<String, TestError> {
    let token = reply.body["data"]["access_token"]
        .as_str()
        .ok_or("missing access token")?;
    Ok(format!("Bearer {token}"))
}

fn cookie_from(reply: &Reply) -> Result<String, TestError> {
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers.get_all(SET_COOKIE).iter().count(), 1);
    assert_eq!(reply.headers[CACHE_CONTROL], "no-store");
    let cookie = reply.headers[SET_COOKIE].to_str()?;
    let (pair, attrs) = cookie.split_once("; ").ok_or("cookie lacks attributes")?;
    let value = pair
        .strip_prefix("__Host-authkit=")
        .ok_or("unexpected cookie name")?;
    let (_, secret) = value.split_once('.').ok_or("cookie lacks secret")?;
    assert!(!secret.is_empty());
    assert!(
        !reply.raw_body.contains(value),
        "response leaked the cookie value"
    );
    assert!(
        !reply.raw_body.contains(secret),
        "response leaked the cookie secret"
    );
    let log_id = reply.body["log_id"].as_str().ok_or("reply lacks log_id")?;
    let log_id = Uuid::parse_str(log_id).map_err(|_| "reply log_id is not a UUID")?;
    assert!(
        reply.body == json!({"log_id": log_id, "code": 200, "status": true, "message": "success"}),
        "expected the empty success envelope"
    );
    for attr in [
        "Path=/",
        "Max-Age=2592000",
        "HttpOnly",
        "SameSite=Strict",
        "Secure",
    ] {
        assert!(
            attrs.split("; ").any(|value| value == attr),
            "missing {attr}"
        );
    }
    assert!(!attrs.to_ascii_lowercase().contains("domain"));
    Ok(pair.to_owned())
}

fn assert_unauthorized(reply: Reply) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.headers[WWW_AUTHENTICATE], "Bearer");
    assert_eq!(reply.body["error"][0]["code"], "unauthorized");
    assert!(!reply.headers.contains_key(SET_COOKIE));
}

async fn profile(app: &Router, cookie: &str) -> Result<Reply, TestError> {
    send(app, Method::GET, PROFILE, &[(COOKIE, cookie)], "").await
}

fn web_session_key(app_name: &str, cookie: &str) -> Result<String, TestError> {
    let (name_and_id, _) = cookie.split_once('.').ok_or("cookie lacks session ID")?;
    let sid = name_and_id
        .strip_prefix("__Host-authkit=")
        .ok_or("unexpected cookie name")?;
    Ok(format!("{app_name}:auth:session:{sid}"))
}

fn password_change(password: &str, new_password: &str) -> String {
    json!({"current_password": password, "new_password": new_password}).to_string()
}

#[sqlx::test(migrations = false)]
async fn web_login_sets_a_cookie_and_returns_no_token(pool: PgPool) -> TestResult {
    let app = app(&setup(&pool, web_config()).await?);
    let cookie = web_login(&app, PASSWORD).await?;
    let reply = profile(&app, &cookie).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["data"]["email"], EMAIL);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn cookie_request_extends_web_session_expiry(pool: PgPool) -> TestResult {
    let mut config = web_config();
    config.refresh_ttl = Duration::from_secs(60);
    let app_name = config.app_name.clone();
    let app = app(&setup(&pool, config).await?);
    let cookie = web_login(&app, PASSWORD).await?;
    let key = web_session_key(&app_name, &cookie)?;
    let mut redis = common::redis().await?;
    let login_at: i64 = redis::cmd("HGET")
        .arg(&key)
        .arg("login_at")
        .query_async(&mut redis)
        .await?;

    redis::pipe()
        .atomic()
        .cmd("HSET")
        .arg(&key)
        .arg("last_activity")
        .arg(login_at - 40_000)
        .ignore()
        .cmd("PEXPIRE")
        .arg(&key)
        .arg(20_000)
        .ignore()
        .query_async::<()>(&mut redis)
        .await?;
    let before: i64 = redis::cmd("PEXPIRETIME")
        .arg(&key)
        .query_async(&mut redis)
        .await?;
    assert!(before > 0);

    assert_eq!(profile(&app, &cookie).await?.status, StatusCode::OK);
    let after: i64 = redis::cmd("PEXPIRETIME")
        .arg(&key)
        .query_async(&mut redis)
        .await?;
    assert!(
        after > before,
        "authenticated request did not extend the Redis expiry"
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn cookie_request_succeeds_when_redis_denies_the_activity_write(pool: PgPool) -> TestResult {
    let config = web_config();
    let online = app(&setup(&pool, config.clone()).await?);
    let cookie = web_login(&online, PASSWORD).await?;
    let key = web_session_key(&config.app_name, &cookie)?;
    let mut redis = common::redis().await?;
    let login_at: i64 = redis::cmd("HGET")
        .arg(&key)
        .arg("login_at")
        .query_async(&mut redis)
        .await?;
    let stale = login_at - 120_000;
    redis::cmd("HSET")
        .arg(&key)
        .arg("last_activity")
        .arg(stale)
        .query_async::<()>(&mut redis)
        .await?;

    let user = format!("{}-read-only", config.app_name);
    let password = Uuid::new_v4().to_string();
    let connection = std::env::var("AUTHKIT_TEST_REDIS_URL")?.into_connection_info()?;
    let settings = connection
        .redis_settings()
        .clone()
        .set_username(&user)
        .set_password(&password);
    let client = redis::Client::open(connection.set_redis_settings(settings))?;
    let acl_user = user.clone();
    let acl_key = key.clone();
    let mut admin = redis.clone();
    let request = tokio::spawn(async move {
        redis::cmd("ACL")
            .arg("SETUSER")
            .arg(&acl_user)
            .arg("on")
            .arg(format!(">{password}"))
            .arg(format!("~{acl_key}"))
            .arg(&[
                "+ping",
                "+hello",
                "+select",
                "+client|setinfo",
                "+hmget",
                "+evalsha",
                "+script|load",
                "+time",
            ])
            .query_async::<()>(&mut admin)
            .await?;
        let mut read_only = client
            .get_connection_manager_with_config(
                ConnectionManagerConfig::new().set_response_timeout(Some(Duration::from_secs(30))),
            )
            .await?;
        let activity: Vec<i64> = redis::cmd("HMGET")
            .arg(&acl_key)
            .arg("last_activity")
            .query_async(&mut read_only)
            .await?;
        assert_eq!(activity, [stale]);
        let app = app(&Kit::new(config, pool, read_only, None)?);
        profile(&app, &cookie).await
    })
    .await;

    // Delete the temporary user before propagating a request error or panic.
    let deleted: i64 = redis::cmd("ACL")
        .arg("DELUSER")
        .arg(&user)
        .query_async(&mut redis)
        .await?;
    let reply = request??;
    assert_eq!(deleted, 1);
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["data"]["email"], EMAIL);
    let activity: i64 = redis::cmd("HGET")
        .arg(&key)
        .arg("last_activity")
        .query_async(&mut redis)
        .await?;
    assert_eq!(activity, stale);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn web_login_needs_the_exact_origin(pool: PgPool) -> TestResult {
    let mut config = web_config();
    config.limits.auth_per_minute = 5;
    let app = app(&setup(&pool, config).await?);
    for origin in [None, Some(WRONG_ORIGIN)].into_iter().cycle().take(6) {
        let reply = login(&app, WEB_LOGIN, origin, EMAIL, "wrong").await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.body["error"][0]["code"], "forbidden");
        assert!(!reply.headers.contains_key(SET_COOKIE));
    }
    for _ in 0..4 {
        let reply = login(&app, WEB_LOGIN, Some(ORIGIN_URL), EMAIL, "wrong").await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["error"][0]["code"], "invalid_credentials");
    }
    web_login(&app, PASSWORD).await?;
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn web_login_is_absent_without_web_origin(pool: PgPool) -> TestResult {
    let mut config = web_config();
    let enabled = app(&setup(&pool, config.clone()).await?);
    let cookie = web_login(&enabled, PASSWORD).await?;
    assert_eq!(profile(&enabled, &cookie).await?.status, StatusCode::OK);

    config.web_origin = None;
    let disabled = app(&Kit::new(config, pool, common::redis().await?, None)?);
    let reply = login(&disabled, WEB_LOGIN, Some(ORIGIN_URL), EMAIL, PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_unauthorized(profile(&disabled, &cookie).await?);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn web_login_shares_the_login_limits(pool: PgPool) -> TestResult {
    let mut config = web_config();
    config.limits.auth_per_minute = 7;
    let app = app(&setup(&pool, config).await?);
    for path in [BASE_LOGIN, WEB_LOGIN, BASE_LOGIN, WEB_LOGIN, BASE_LOGIN] {
        let reply = login(&app, path, Some(ORIGIN_URL), EMAIL, "wrong").await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["error"][0]["code"], "invalid_credentials");
    }
    for path in [BASE_LOGIN, WEB_LOGIN] {
        let reply = login(&app, path, Some(ORIGIN_URL), EMAIL, PASSWORD).await?;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    }
    let reply = login(
        &app,
        WEB_LOGIN,
        Some(ORIGIN_URL),
        "different@example.test",
        PASSWORD,
    )
    .await?;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    let reply = login(&app, BASE_LOGIN, None, "different@example.test", PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn cookie_writes_need_the_origin_and_reads_do_not(pool: PgPool) -> TestResult {
    let app = app(&setup(&pool, web_config()).await?);
    let cookie = web_login(&app, PASSWORD).await?;
    assert_eq!(profile(&app, &cookie).await?.status, StatusCode::OK);
    assert_eq!(
        send(&app, Method::HEAD, PROFILE, &[(COOKIE, &cookie)], "")
            .await?
            .status,
        StatusCode::OK
    );
    let body = r#"{"name":"Browser Renamed"}"#;
    for headers in [
        vec![(COOKIE, cookie.as_str())],
        vec![(COOKIE, &cookie), (ORIGIN, WRONG_ORIGIN)],
        vec![
            (COOKIE, &cookie),
            (ORIGIN, ORIGIN_URL),
            (ORIGIN, ORIGIN_URL),
        ],
    ] {
        let reply = send(&app, Method::PUT, PROFILE, &headers, body).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.body["error"][0]["code"], "forbidden");
    }
    assert_eq!(
        profile(&app, &cookie).await?.body["data"]["name"],
        "Browser Owner"
    );
    let reply = send(
        &app,
        Method::PUT,
        PROFILE,
        &[(COOKIE, &cookie), (ORIGIN, ORIGIN_URL)],
        body,
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["data"]["name"], "Browser Renamed");
    let invalid = send(
        &app,
        Method::PUT,
        PROFILE,
        &[(COOKIE, "__Host-authkit=malformed")],
        body,
    )
    .await?;
    assert_unauthorized(invalid);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn authorization_header_wins_over_the_cookie(pool: PgPool) -> TestResult {
    let kit = setup(&pool, web_config()).await?;
    let other_email = "other@example.test";
    common::account(&kit, &pool, "Other Owner", other_email, USER).await?;
    let app = app(&kit);
    let cookie = web_login(&app, PASSWORD).await?;
    for header in ["", "Basic abc", "Bearer malformed"] {
        assert_unauthorized(
            send(
                &app,
                Method::GET,
                PROFILE,
                &[(COOKIE, &cookie), (AUTHORIZATION, header)],
                "",
            )
            .await?,
        );
    }
    let reply = login(&app, BASE_LOGIN, None, other_email, PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::OK);
    let bearer = authorization_from(&reply)?;
    let headers = [(COOKIE, cookie.as_str()), (AUTHORIZATION, bearer.as_str())];
    let reply = send(&app, Method::GET, PROFILE, &headers, "").await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["data"]["email"], other_email);
    let reply = send(&app, Method::POST, LOGOUT, &headers, "").await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(!reply.headers.contains_key(SET_COOKIE));
    assert_eq!(profile(&app, &cookie).await?.status, StatusCode::OK);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn cookie_logout_ends_the_session_and_clears_the_cookie(pool: PgPool) -> TestResult {
    let app = app(&setup(&pool, web_config()).await?);
    let cookie = web_login(&app, PASSWORD).await?;
    let headers = [(COOKIE, cookie.as_str()), (ORIGIN, ORIGIN_URL)];
    let reply = send(&app, Method::POST, LOGOUT, &headers, "").await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers.get_all(SET_COOKIE).iter().count(), 1);
    assert_eq!(reply.headers[CACHE_CONTROL], "no-store");
    assert_eq!(
        reply.headers[SET_COOKIE],
        "__Host-authkit=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"
    );
    assert_unauthorized(profile(&app, &cookie).await?);
    assert_unauthorized(send(&app, Method::POST, LOGOUT, &headers, "").await?);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn cookie_password_change_renews_the_cookie(pool: PgPool) -> TestResult {
    let app = app(&setup(&pool, web_config()).await?);
    let cookie = web_login(&app, PASSWORD).await?;
    let bearer = bearer_login(&app).await?;
    let headers = [(COOKIE, cookie.as_str()), (ORIGIN, ORIGIN_URL)];
    let reply = send(
        &app,
        Method::PUT,
        CHANGE_PASSWORD,
        &headers,
        &password_change(PASSWORD, NEW_PASSWORD),
    )
    .await?;
    let renewed = cookie_from(&reply)?;
    assert_unauthorized(profile(&app, &cookie).await?);
    assert_eq!(profile(&app, &renewed).await?.status, StatusCode::OK);
    assert_unauthorized(send(&app, Method::GET, PROFILE, &[(AUTHORIZATION, &bearer)], "").await?);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn token_password_change_is_unchanged(pool: PgPool) -> TestResult {
    let app = app(&setup(&pool, web_config()).await?);
    let bearer = bearer_login(&app).await?;
    let reply = send(
        &app,
        Method::PUT,
        CHANGE_PASSWORD,
        &[(AUTHORIZATION, &bearer)],
        &password_change(PASSWORD, NEW_PASSWORD),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(!reply.headers.contains_key(SET_COOKIE));
    assert!(reply.body["data"]["refresh_token"].is_string());
    let renewed = authorization_from(&reply)?;
    assert_eq!(
        send(&app, Method::GET, PROFILE, &[(AUTHORIZATION, &renewed)], "")
            .await?
            .status,
        StatusCode::OK
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn web_sessions_are_listed_and_revoked_like_others(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = web_config();
    config.password_reset_url = Some("https://keelwatch.imyourz.com/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool.clone(), common::redis().await?, Some(mailer))?;
    common::account(&kit, &pool, "Browser Owner", EMAIL, USER).await?;
    let app = app(&kit);
    let cookie = web_login(&app, PASSWORD).await?;
    let bearer = bearer_login(&app).await?;
    let list = send(
        &app,
        Method::GET,
        "/auth/sessions",
        &[(COOKIE, &cookie)],
        "",
    )
    .await?;
    assert_eq!(list.status, StatusCode::OK);
    let sessions = list.body["data"].as_array().ok_or("sessions missing")?;
    assert_eq!(sessions.len(), 2);
    let current = sessions
        .iter()
        .find(|session| session["current"] == true)
        .ok_or("current session missing")?;
    let id = current["id"].as_str().ok_or("session id missing")?;
    let revoked = send(
        &app,
        Method::DELETE,
        &format!("/auth/sessions/{id}"),
        &[(AUTHORIZATION, &bearer)],
        "",
    )
    .await?;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_unauthorized(profile(&app, &cookie).await?);

    let cookie = web_login(&app, PASSWORD).await?;
    let forgot = send(
        &app,
        Method::POST,
        "/auth/password/forgot",
        &[],
        &json!({"email": EMAIL}).to_string(),
    )
    .await?;
    assert_eq!(forgot.status, StatusCode::OK);
    let message = tokio::time::timeout(Duration::from_secs(5), mail.recv())
        .await?
        .ok_or("reset mail missing")?;
    let common::RecordedMail::Reset { link, .. } = message else {
        return Err("expected reset mail".into());
    };
    let (_, token) = link.split_once("token=").ok_or("reset token missing")?;
    let reply = send(
        &app,
        Method::POST,
        "/auth/password/reset",
        &[],
        &json!({"token": token, "password": NEW_PASSWORD}).to_string(),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_unauthorized(profile(&app, &cookie).await?);

    let cookie = web_login(&app, NEW_PASSWORD).await?;
    kit.set_password(EMAIL, PASSWORD).await?;
    assert_unauthorized(profile(&app, &cookie).await?);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn web_sessions_count_toward_the_session_limit(pool: PgPool) -> TestResult {
    let mut config = web_config();
    config.limits.auth_per_minute = 200;
    let app = app(&setup(&pool, config).await?);
    let oldest = web_login(&app, PASSWORD).await?;
    let bearer = bearer_login(&app).await?;
    for _ in 0..98 {
        bearer_login(&app).await?;
    }
    assert_eq!(profile(&app, &oldest).await?.status, StatusCode::OK);
    let newest = web_login(&app, PASSWORD).await?;
    assert_unauthorized(profile(&app, &oldest).await?);
    let list = send(
        &app,
        Method::GET,
        "/auth/sessions",
        &[(COOKIE, &newest)],
        "",
    )
    .await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body["data"].as_array().map(Vec::len), Some(100));
    let list = send(
        &app,
        Method::GET,
        "/auth/sessions",
        &[(AUTHORIZATION, &bearer)],
        "",
    )
    .await?;
    assert_eq!(list.status, StatusCode::OK);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn cookie_permissions_follow_the_role(pool: PgPool) -> TestResult {
    let app = app(&setup(&pool, web_config()).await?);
    let cookie = web_login(&app, PASSWORD).await?;
    let headers = [(COOKIE, cookie.as_str())];
    let reply = send(&app, Method::GET, "/users", &headers, "").await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.body["error"][0]["code"], "forbidden");
    let permission = common::insert_permission(&pool, "users", "list", "List users").await?;
    common::grant_permission(&pool, USER, permission).await?;
    let reply = send(&app, Method::GET, "/users", &headers, "").await?;
    assert_eq!(reply.status, StatusCode::OK);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn redis_failure_is_unavailable_not_signed_out(pool: PgPool) -> TestResult {
    let config = web_config();
    let online = app(&setup(&pool, config.clone()).await?);
    let cookie = web_login(&online, PASSWORD).await?;
    let offline = app(&Kit::new(config, pool, common::unavailable_redis()?, None)?);
    let reply = profile(&offline, &cookie).await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!reply.headers.contains_key(SET_COOKIE));
    let reply = login(&offline, WEB_LOGIN, Some(ORIGIN_URL), EMAIL, PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!reply.headers.contains_key(SET_COOKIE));
    let reply = login(&offline, WEB_LOGIN, Some(WRONG_ORIGIN), EMAIL, PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn web_login_racing_password_change_leaves_old_cookies_rejected(pool: PgPool) -> TestResult {
    let app = app(&setup(&pool, web_config()).await?);
    let cookie = web_login(&app, PASSWORD).await?;
    let headers = [(COOKIE, cookie.as_str()), (ORIGIN, ORIGIN_URL)];
    let body = password_change(PASSWORD, NEW_PASSWORD);
    let (raced, changed) = tokio::join!(
        login(&app, WEB_LOGIN, Some(ORIGIN_URL), EMAIL, PASSWORD),
        send(&app, Method::PUT, CHANGE_PASSWORD, &headers, &body)
    );
    let raced = raced?;
    let renewed = cookie_from(&changed?)?;
    if raced.status == StatusCode::OK {
        assert_unauthorized(profile(&app, &cookie_from(&raced)?).await?);
    } else {
        assert_eq!(raced.status, StatusCode::UNAUTHORIZED);
        assert!(!raced.headers.contains_key(SET_COOKIE));
    }
    assert_eq!(profile(&app, &renewed).await?.status, StatusCode::OK);

    // Simulate a stale record written after password-change revocation.
    sqlx::query("UPDATE users SET auth_version = auth_version + 1 WHERE email = $1")
        .bind(EMAIL)
        .execute(&pool)
        .await?;
    assert_unauthorized(profile(&app, &renewed).await?);
    Ok(())
}
