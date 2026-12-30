mod common;

use std::{
    error::Error,
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use authkit::{Kit, MailError, Mailer, Registration, SmtpMailer, SmtpOptions, SmtpTls, role::USER};
use axum::{
    Router,
    http::{Method, StatusCode},
};
use serde_json::Value;
use sqlx::PgPool;
use tokio::{
    sync::{Barrier, mpsc},
    task::JoinSet,
    time::timeout,
};

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

#[tokio::test]
async fn remote_plaintext_smtp_warns_and_loopback_stays_quiet() -> TestResult {
    let events = Arc::new(Mutex::new(Vec::new()));
    let subscriber = EventCapture(Arc::clone(&events));
    tracing::subscriber::with_default(subscriber, || {
        assert!(
            SmtpMailer::new(SmtpOptions {
                host: "smtp.example.test".to_owned(),
                port: 25,
                username: None,
                password: None,
                from: "Authkit <no-reply@example.test>".to_owned(),
                tls: SmtpTls::None,
                app_name: "Authkit".to_owned(),
            })
            .is_ok()
        );
        assert!(
            SmtpMailer::new(SmtpOptions {
                host: "127.0.0.1".to_owned(),
                port: 25,
                username: None,
                password: None,
                from: "Authkit <no-reply@example.test>".to_owned(),
                tls: SmtpTls::None,
                app_name: "Authkit".to_owned(),
            })
            .is_ok()
        );
    });
    let events = events
        .lock()
        .map_err(|_| std::io::Error::other("log capture lock was poisoned"))?;
    assert_eq!(events.len(), 1);
    assert!(
        events[0].contains(
            "Plaintext SMTP can expose OTP codes and password reset links on the network"
        )
    );
    assert!(!events[0].contains("smtp.example.test"));
    Ok(())
}

#[derive(Clone)]
struct EventCapture(Arc<Mutex<Vec<String>>>);

struct EventFields(Vec<String>);

enum FailedMailAttempt {
    Otp { to: String, code: String },
    Reset { to: String, link: String },
}

struct FailingMailer(mpsc::UnboundedSender<FailedMailAttempt>);

fn failing_mailer() -> (
    Arc<FailingMailer>,
    mpsc::UnboundedReceiver<FailedMailAttempt>,
) {
    let (sender, receiver) = mpsc::unbounded_channel();
    (Arc::new(FailingMailer(sender)), receiver)
}

#[async_trait::async_trait]
impl Mailer for FailingMailer {
    async fn send_otp(&self, to: &str, code: &str, _ttl: Duration) -> Result<(), MailError> {
        let _ = self.0.send(FailedMailAttempt::Otp {
            to: to.to_owned(),
            code: code.to_owned(),
        });
        Err(MailError::new("SMTP authentication failed"))
    }

    async fn send_password_reset(
        &self,
        to: &str,
        link: &str,
        _ttl: Duration,
    ) -> Result<(), MailError> {
        let _ = self.0.send(FailedMailAttempt::Reset {
            to: to.to_owned(),
            link: link.to_owned(),
        });
        Err(MailError::new("SMTP authentication failed"))
    }
}

impl tracing::subscriber::Subscriber for EventCapture {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = EventFields(Vec::new());
        event.record(&mut fields);
        if let Ok(mut events) = self.0.lock() {
            events.push(fields.0.join(" "));
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

impl tracing::field::Visit for EventFields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.0.push(format!("{}={value:?}", field.name()));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push(format!("{}={value}", field.name()));
    }
}

fn app(kit: &Kit) -> Router {
    Router::new().nest("/api", kit.routes()).layer(kit.layer())
}

fn has_error(body: &Value, field: &str, code: &str) -> bool {
    body["error"].as_array().is_some_and(|errors| {
        errors
            .iter()
            .any(|error| error["field"] == field && error["code"] == code)
    })
}

async fn link(
    receiver: &mut tokio::sync::mpsc::UnboundedReceiver<common::RecordedMail>,
) -> Result<(String, String), Box<dyn Error + Send + Sync>> {
    let mail = timeout(Duration::from_secs(5), receiver.recv())
        .await?
        .ok_or("recording mailer closed")?;
    match mail {
        common::RecordedMail::Reset { to, link } => Ok((to, link)),
        common::RecordedMail::Otp { .. } => Err("expected password reset mail".into()),
    }
}

fn token_from_link(link: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
    link.split_once("token=")
        .map(|(_, token)| token.to_owned())
        .ok_or_else(|| "reset link omitted token".into())
}

fn reset_config() -> authkit::Config {
    let mut config = common::config();
    config.registration = Registration::Open;
    config.password_reset_url = Some("https://example.test/reset?source=email".to_owned());
    config
}

#[sqlx::test(migrations = false)]
async fn forgot_is_generic_and_sends_link_with_query_delimiter(pool: PgPool) -> TestResult {
    use sha2::{Digest, Sha256};

    authkit::migrate(&pool).await?;
    let config = reset_config();
    let app_name = config.app_name.clone();
    let redis = common::redis().await?;
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool.clone(), redis.clone(), Some(mailer))?;
    common::create_user(
        &kit,
        &pool,
        "Reset Owner",
        "reset-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 61]);
    let known = common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        r#"{"email":"reset-owner@example.test"}"#,
        address,
    )
    .await?;
    let unknown = common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        r#"{"email":"missing-owner@example.test"}"#,
        address,
    )
    .await?;
    assert_eq!(known.status, StatusCode::OK);
    assert_eq!(unknown.status, StatusCode::OK);
    let mut known_body = known.body.clone();
    let mut unknown_body = unknown.body.clone();
    if let Some(object) = known_body.as_object_mut() {
        object.remove("log_id");
    }
    if let Some(object) = unknown_body.as_object_mut() {
        object.remove("log_id");
    }
    assert_eq!(known_body, unknown_body);
    assert!(known.body["data"].is_null());
    let (to, reset_link) = link(&mut mail).await?;
    assert_eq!(to, "reset-owner@example.test");
    assert!(reset_link.starts_with("https://example.test/reset?source=email&token="));
    assert!(!known.body.to_string().contains("token="));
    let token = token_from_link(&reset_link)?;
    let digest = Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let key = format!("{app_name}:auth:password:reset:{digest}");
    let mut connection = redis;
    let stored: Option<String> = redis::cmd("GET")
        .arg(&key)
        .query_async(&mut connection)
        .await?;
    assert!(stored.is_some());
    assert!(!key.contains(&token));
    assert!(!key.contains("reset-owner@example.test"));
    assert!(!stored.is_some_and(|value| value.contains(&token)));
    kit.close().await;
    assert!(matches!(
        mail.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn reset_validates_before_consuming_token_and_revokes_sessions(pool: PgPool) -> TestResult {
    use sha2::{Digest, Sha256};

    authkit::migrate(&pool).await?;
    let config = reset_config();
    let app_name = config.app_name.clone();
    let redis = common::redis().await?;
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool.clone(), redis.clone(), Some(mailer))?;
    common::create_user(
        &kit,
        &pool,
        "Reset Owner",
        "reset-flow@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 62]);
    let login = common::send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"reset-flow@example.test","password":"Strong@Pass9"}"#,
        address,
    )
    .await?;
    let access = login.body["data"]["access_token"]
        .as_str()
        .ok_or("login omitted access token")?
        .to_owned();
    let forgot = common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        r#"{"email":"reset-flow@example.test"}"#,
        address,
    )
    .await?;
    assert_eq!(forgot.status, StatusCode::OK);
    let (_, reset_link) = link(&mut mail).await?;
    let token = token_from_link(&reset_link)?;

    let missing = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        r#"{"password":"Better@Pass8"}"#,
        address,
    )
    .await?;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&missing.body, "token", "invalid_token"));

    let unknown = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        r#"{"token":"not-an-issued-token","password":"Better@Pass8"}"#,
        address,
    )
    .await?;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&unknown.body, "token", "invalid_token"));

    let weak = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        &serde_json::json!({"token": token, "password": "weak"}).to_string(),
        address,
    )
    .await?;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&weak.body, "password", "weak_password"));
    let same = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        &serde_json::json!({"token": token, "password": "Strong@Pass9"}).to_string(),
        address,
    )
    .await?;
    assert_eq!(same.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&same.body, "password", "invalid_format"));

    let email_hash = Sha256::digest(b"reset-flow@example.test")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let count_key = format!("{app_name}:auth:attempt:email:{email_hash}:count");
    let pause_key = format!("{app_name}:auth:attempt:email:{email_hash}:pause");
    let mut connection = redis.clone();
    for key in [&count_key, &pause_key] {
        let _: String = redis::cmd("SET")
            .arg(key)
            .arg("1")
            .query_async(&mut connection)
            .await?;
    }

    let changed = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        &serde_json::json!({"token": token, "password": "Better@Pass8"}).to_string(),
        address,
    )
    .await?;
    assert_eq!(changed.status, StatusCode::OK);
    assert!(changed.body["data"].is_null());
    let remaining: i64 = redis::cmd("EXISTS")
        .arg(&count_key)
        .arg(&pause_key)
        .query_async(&mut connection)
        .await?;
    assert_eq!(remaining, 0);
    assert_eq!(
        common::send(
            &app,
            Method::GET,
            "/api/auth/me",
            Some(&access),
            "",
            address
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        common::send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"reset-flow@example.test","password":"Strong@Pass9"}"#,
            address,
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        common::send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"reset-flow@example.test","password":"Better@Pass8"}"#,
            address,
        )
        .await?
        .status,
        StatusCode::OK
    );
    let reused = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        &serde_json::json!({"token": token, "password": "Another@Pass7"}).to_string(),
        address,
    )
    .await?;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&reused.body, "token", "invalid_token"));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn reset_token_is_invalid_after_password_changes(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(
        reset_config(),
        pool.clone(),
        common::redis().await?,
        Some(mailer),
    )?;
    common::create_user(
        &kit,
        &pool,
        "Reset Owner",
        "stale-reset@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 63]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        r#"{"email":"stale-reset@example.test"}"#,
        address,
    )
    .await?;
    let (_, reset_link) = link(&mut mail).await?;
    let token = token_from_link(&reset_link)?;
    kit.set_password("stale-reset@example.test", "Changed@Pass8")
        .await?;
    let stale = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        &serde_json::json!({"token": token, "password": "Another@Pass7"}).to_string(),
        address,
    )
    .await?;
    assert_eq!(stale.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&stale.body, "token", "invalid_token"));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn simultaneous_reset_requests_consume_one_token(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(
        reset_config(),
        pool.clone(),
        common::redis().await?,
        Some(mailer),
    )?;
    common::create_user(
        &kit,
        &pool,
        "Reset Owner",
        "race-reset@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 64]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        r#"{"email":"race-reset@example.test"}"#,
        address,
    )
    .await?;
    let (_, reset_link) = link(&mut mail).await?;
    let token = token_from_link(&reset_link)?;
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = JoinSet::new();
    for password in ["Better@Pass8", "Different@Pass7"] {
        let app = app.clone();
        let barrier = Arc::clone(&barrier);
        let body = serde_json::json!({"token": token, "password": password}).to_string();
        tasks.spawn(async move {
            barrier.wait().await;
            common::send(
                &app,
                Method::POST,
                "/api/auth/password/reset",
                None,
                &body,
                address,
            )
            .await
        });
    }
    let mut ok = 0;
    let mut invalid = 0;
    while let Some(result) = tasks.join_next().await {
        let reply = result??;
        match reply.status {
            StatusCode::OK => ok += 1,
            StatusCode::BAD_REQUEST if has_error(&reply.body, "token", "invalid_token") => {
                invalid += 1;
            }
            status => return Err(format!("unexpected reset status: {status}").into()),
        }
    }
    assert_eq!(ok, 1);
    assert_eq!(invalid, 1);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn expired_and_deleted_user_reset_tokens_are_invalid(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = reset_config();
    config.reset_ttl = Duration::from_millis(20);
    config.resend_cooldown = Duration::ZERO;
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool.clone(), common::redis().await?, Some(mailer))?;
    let user_id = common::create_user(
        &kit,
        &pool,
        "Reset Owner",
        "expired-reset@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 67]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        r#"{"email":"expired-reset@example.test"}"#,
        address,
    )
    .await?;
    let (_, expired_link) = link(&mut mail).await?;
    let expired_token = token_from_link(&expired_link)?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let expired = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        &serde_json::json!({"token": expired_token, "password": "Better@Pass8"}).to_string(),
        address,
    )
    .await?;
    assert_eq!(expired.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&expired.body, "token", "invalid_token"));

    common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        r#"{"email":"expired-reset@example.test"}"#,
        address,
    )
    .await?;
    let (_, deleted_link) = link(&mut mail).await?;
    let deleted_token = token_from_link(&deleted_link)?;
    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await?;
    let deleted = common::send(
        &app,
        Method::POST,
        "/api/auth/password/reset",
        None,
        &serde_json::json!({"token": deleted_token, "password": "Better@Pass8"}).to_string(),
        address,
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&deleted.body, "token", "invalid_token"));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn mail_routes_need_mailer_and_failures_log_causes_without_secrets(
    pool: PgPool,
) -> TestResult {
    let events = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::set_global_default(EventCapture(Arc::clone(&events)))?;
    authkit::migrate(&pool).await?;
    let mut no_mail_config = common::config();
    no_mail_config.registration = Registration::Open;
    let no_mail = Kit::new(no_mail_config, pool.clone(), common::redis().await?, None)?;
    let no_mail_app = app(&no_mail);
    for path in ["/api/auth/password/forgot", "/api/auth/password/reset"] {
        assert_eq!(
            common::send(
                &no_mail_app,
                Method::POST,
                path,
                None,
                "{}",
                common::address([192, 0, 2, 65]),
            )
            .await?
            .status,
            StatusCode::NOT_FOUND
        );
    }

    let (mailer, mut attempts) = failing_mailer();
    let mut config = reset_config();
    config.registration = Registration::OpenWithOtp;
    let kit = Kit::new(config, pool.clone(), common::redis().await?, Some(mailer))?;
    common::create_user(
        &kit,
        &pool,
        "Failure Owner",
        "reset-failure@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = app(&kit);
    let otp_email = "otp-failure@example.test";
    let otp_reply = common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        &serde_json::json!({"email": otp_email}).to_string(),
        common::address([192, 0, 2, 66]),
    )
    .await?;
    assert_eq!(otp_reply.status, StatusCode::OK);
    let otp_log_id = otp_reply.body["log_id"]
        .as_str()
        .ok_or("OTP response omitted log id")?
        .to_owned();
    let otp_attempt = timeout(Duration::from_secs(5), attempts.recv())
        .await?
        .ok_or("failing mailer closed")?;
    let otp = match otp_attempt {
        FailedMailAttempt::Otp { to, code } => {
            assert_eq!(to, otp_email);
            code
        }
        FailedMailAttempt::Reset { .. } => return Err("expected OTP mail attempt".into()),
    };

    let reset_email = "reset-failure@example.test";
    let reset_reply = common::send(
        &app,
        Method::POST,
        "/api/auth/password/forgot",
        None,
        &serde_json::json!({"email": reset_email}).to_string(),
        common::address([192, 0, 2, 67]),
    )
    .await?;
    assert_eq!(reset_reply.status, StatusCode::OK);
    let reset_log_id = reset_reply.body["log_id"]
        .as_str()
        .ok_or("password reset response omitted log id")?
        .to_owned();
    let reset_attempt = timeout(Duration::from_secs(5), attempts.recv())
        .await?
        .ok_or("failing mailer closed")?;
    let link = match reset_attempt {
        FailedMailAttempt::Reset { to, link } => {
            assert_eq!(to, reset_email);
            link
        }
        FailedMailAttempt::Otp { .. } => return Err("expected reset mail attempt".into()),
    };

    kit.close().await;
    let events = events.lock().map_err(|_| "log capture lock was poisoned")?;
    let otp_failure = events
        .iter()
        .find(|event| {
            event.contains("registration email job failed") && event.contains(&otp_log_id)
        })
        .ok_or("failed OTP mail did not log with the request id")?;
    let reset_failure = events
        .iter()
        .find(|event| {
            event.contains("password reset email job failed") && event.contains(&reset_log_id)
        })
        .ok_or("failed reset mail did not log with the request id")?;
    for event in [otp_failure, reset_failure] {
        assert!(event.contains("mail operation failed: SMTP authentication failed"));
    }
    assert!(events.iter().all(|event| {
        [otp_email, reset_email, otp.as_str(), link.as_str()]
            .iter()
            .all(|secret| !event.contains(secret))
    }));
    Ok(())
}
