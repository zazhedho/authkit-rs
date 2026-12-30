#![allow(dead_code)]

use std::{error::Error, net::SocketAddr, sync::Arc, time::Duration};

use authkit::{Config, Kit, MailError, Mailer, Registration};
use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri},
};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tower::ServiceExt;
use uuid::Uuid;

pub type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

pub const AUTHORIZATION_LOCK_ID: i64 = 0x617574686b6974;

pub async fn context(pool: PgPool) -> Result<(Kit, Router), Box<dyn Error + Send + Sync>> {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(config(), pool, redis().await?, None)?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    Ok((kit, app))
}

pub async fn account(
    kit: &Kit,
    pool: &PgPool,
    name: &str,
    email: &str,
    role_id: Uuid,
) -> Result<Uuid, Box<dyn Error + Send + Sync>> {
    let id = kit.create_superadmin(name, email, "Strong@Pass9").await?;
    sqlx::query("UPDATE users SET role_id = $2 WHERE id = $1")
        .bind(id)
        .bind(role_id)
        .execute(pool)
        .await?;
    Ok(id)
}

pub async fn login(app: &Router, email: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
    let reply = send(
        app,
        Method::POST,
        "/api/auth/login",
        None,
        &serde_json::json!({"email": email, "password": "Strong@Pass9"}).to_string(),
        address([192, 0, 2, 71]),
    )
    .await?;
    if reply.status != StatusCode::OK {
        return Err(format!("login returned {}", reply.status).into());
    }
    reply.body["data"]["access_token"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "login omitted access token".into())
}

pub async fn call(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Result<Reply, Box<dyn Error + Send + Sync>> {
    send(app, method, path, token, body, address([192, 0, 2, 72])).await
}

pub fn has_error(body: &Value, field: &str, code: &str) -> bool {
    body["error"].as_array().is_some_and(|errors| {
        errors
            .iter()
            .any(|error| error["field"] == field && error["code"] == code)
    })
}

pub async fn authorization_lock_waiters(
    pool: &PgPool,
) -> Result<i64, Box<dyn Error + Send + Sync>> {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks
         WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND locktype = 'advisory' AND NOT granted AND objsubid = 1
           AND classid = (($1::bigint >> 32)::oid)
           AND objid = ($1::bigint & 4294967295)::oid",
    )
    .bind(AUTHORIZATION_LOCK_ID)
    .fetch_one(pool)
    .await
    .map_err(Into::into)
}

pub async fn wait_for_authorization_lock_waiters(
    pool: &PgPool,
    expected: i64,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if authorization_lock_waiters(pool).await? >= expected {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "fewer than {expected} requests waited for the authorization lock"
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub async fn insert_permission(
    pool: &PgPool,
    resource: &str,
    action: &str,
    description: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO permissions (id, resource, action, description)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (resource, action) DO UPDATE SET description = EXCLUDED.description
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(resource)
    .bind(action)
    .bind(description)
    .fetch_one(pool)
    .await
}

pub async fn grant_permission(
    pool: &PgPool,
    role_id: Uuid,
    permission_id: Uuid,
) -> Result<(), sqlx::Error> {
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

pub enum RecordedMail {
    Otp { to: String, code: String },
    Reset { to: String, link: String },
}

pub struct RecordingMailer {
    sender: UnboundedSender<RecordedMail>,
    fail: bool,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

pub fn recording_mailer(fail: bool) -> (Arc<RecordingMailer>, UnboundedReceiver<RecordedMail>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    (Arc::new(RecordingMailer { sender, fail }), receiver)
}

#[async_trait::async_trait]
impl Mailer for RecordingMailer {
    async fn send_otp(&self, to: &str, code: &str, _ttl: Duration) -> Result<(), MailError> {
        if self.fail {
            return Err(MailError::new("test mail failure"));
        }
        let _ = self.sender.send(RecordedMail::Otp {
            to: to.to_owned(),
            code: code.to_owned(),
        });
        Ok(())
    }

    async fn send_password_reset(
        &self,
        to: &str,
        link: &str,
        _ttl: Duration,
    ) -> Result<(), MailError> {
        if self.fail {
            return Err(MailError::new("test mail failure"));
        }
        let _ = self.sender.send(RecordedMail::Reset {
            to: to.to_owned(),
            link: link.to_owned(),
        });
        Ok(())
    }
}

pub async fn send(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &str,
    address: SocketAddr,
) -> Result<Reply, Box<dyn Error + Send + Sync>> {
    let mut request = Request::new(Body::from(body.to_owned()));
    *request.method_mut() = method;
    *request.uri_mut() = Uri::try_from(path.to_owned())?;
    request
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    if let Some(token) = token {
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {token}").parse::<HeaderValue>()?,
        );
    }
    request.extensions_mut().insert(ConnectInfo(address));
    let response = match app.clone().oneshot(request).await {
        Ok(response) => response,
        Err(error) => match error {},
    };
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok(Reply {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    })
}

pub fn address(ip: [u8; 4]) -> SocketAddr {
    SocketAddr::from((ip, 40000))
}

pub fn app_name() -> String {
    format!("authkit-test-{}", Uuid::new_v4())
}

pub fn config() -> Config {
    let mut config = Config::new(app_name(), "x".repeat(32));
    config.registration = Registration::Open;
    config
}

pub async fn redis() -> Result<ConnectionManager, Box<dyn Error + Send + Sync>> {
    let url = std::env::var("AUTHKIT_TEST_REDIS_URL")?;
    let client = redis::Client::open(url.as_str())
        .map_err(|_| std::io::Error::other("AUTHKIT_TEST_REDIS_URL is invalid"))?;
    client
        .get_connection_manager_with_config(
            ConnectionManagerConfig::new().set_response_timeout(Some(Duration::from_secs(30))),
        )
        .await
        .map_err(|_| std::io::Error::other("cannot connect to test Redis").into())
}

pub fn unavailable_redis() -> Result<ConnectionManager, Box<dyn Error + Send + Sync>> {
    let client = redis::Client::open("redis://127.0.0.1:1/0")?;
    client
        .get_connection_manager_lazy(
            ConnectionManagerConfig::new()
                .set_connection_timeout(Some(std::time::Duration::from_millis(100)))
                .set_response_timeout(Some(std::time::Duration::from_millis(200)))
                .set_number_of_retries(0),
        )
        .map_err(Into::into)
}

pub async fn create_user(
    kit: &Kit,
    pool: &PgPool,
    name: &str,
    email: &str,
    password: &str,
    role_id: Uuid,
) -> Result<Uuid, Box<dyn Error + Send + Sync>> {
    let user_id = kit.create_superadmin(name, email, password).await?;
    sqlx::query("UPDATE users SET role_id = $2 WHERE id = $1")
        .bind(user_id)
        .bind(role_id)
        .execute(pool)
        .await?;
    Ok(user_id)
}
