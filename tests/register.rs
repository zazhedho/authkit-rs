mod common;

use std::{error::Error, time::Duration};

use authkit::{Kit, Registration, role::USER};
use axum::{
    Router,
    http::{Method, StatusCode},
};
use serde_json::Value;
use sqlx::PgPool;
use tokio::{sync::Barrier, task::JoinSet, time::timeout};

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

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

async fn code(
    receiver: &mut tokio::sync::mpsc::UnboundedReceiver<common::RecordedMail>,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let mail = timeout(Duration::from_secs(5), receiver.recv())
        .await?
        .ok_or("recording mailer closed")?;
    match mail {
        common::RecordedMail::Otp { code, .. } => Ok(code),
        common::RecordedMail::Reset { .. } => Err("expected OTP mail".into()),
    }
}

#[sqlx::test(migrations = false)]
async fn otp_registration_creates_a_user_once_without_tokens(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 31]);
    let send = common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"new-owner@example.test"}"#,
        address,
    )
    .await?;
    assert_eq!(send.status, StatusCode::OK);
    let otp = code(&mut mail).await?;
    let body = serde_json::json!({
        "name": "New Owner",
        "email": "new-owner@example.test",
        "password": "Strong@Pass9",
        "otp": otp,
    })
    .to_string();
    let registered = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &body,
        address,
    )
    .await?;
    assert_eq!(registered.status, StatusCode::CREATED);
    assert_eq!(registered.body["data"]["email"], "new-owner@example.test");
    assert_eq!(registered.body["data"]["role"], "user");
    assert!(registered.body["data"]["access_token"].is_null());
    assert!(registered.body["data"]["refresh_token"].is_null());

    let login = common::send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"new-owner@example.test","password":"Strong@Pass9"}"#,
        address,
    )
    .await?;
    assert_eq!(login.status, StatusCode::OK);
    let reused = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &body,
        address,
    )
    .await?;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&reused.body, "otp", "invalid_otp"));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn otp_request_is_generic_and_does_not_store_email_or_code(pool: PgPool) -> TestResult {
    use sha2::{Digest, Sha256};

    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let app_name = config.app_name.clone();
    let redis = common::redis().await?;
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool.clone(), redis.clone(), Some(mailer))?;
    common::create_user(
        &kit,
        &pool,
        "Existing Owner",
        "existing-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 32]);
    let existing = common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"existing-owner@example.test"}"#,
        address,
    )
    .await?;
    let unknown = common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"new-owner@example.test"}"#,
        address,
    )
    .await?;
    assert_eq!(existing.status, StatusCode::OK);
    assert_eq!(unknown.status, StatusCode::OK);
    let mut existing_body = existing.body;
    let mut unknown_body = unknown.body;
    if let Some(object) = existing_body.as_object_mut() {
        object.remove("log_id");
    }
    if let Some(object) = unknown_body.as_object_mut() {
        object.remove("log_id");
    }
    assert_eq!(existing_body, unknown_body);

    let otp = code(&mut mail).await?;
    kit.close().await;
    assert!(matches!(
        mail.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    let digest = Sha256::digest(b"new-owner@example.test")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let otp_key = format!("{app_name}:auth:otp:{digest}:code");
    let mut connection = redis;
    let stored: Option<String> = redis::cmd("GET")
        .arg(otp_key)
        .query_async(&mut connection)
        .await?;
    assert!(stored.is_some());
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{app_name}:auth:*"))
        .query_async(&mut connection)
        .await?;
    assert!(
        keys.iter()
            .all(|key| !key.contains("new-owner@example.test"))
    );
    assert!(keys.iter().all(|key| !key.contains(&otp)));
    assert!(!stored.is_some_and(|value| value.contains(&otp)));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn malformed_otp_and_weak_password_do_not_consume_code(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 33]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"shape@example.test"}"#,
        address,
    )
    .await?;
    let otp = code(&mut mail).await?;
    let missing = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        r#"{"name":"Shape Owner","email":"shape@example.test","password":"Strong@Pass9"}"#,
        address,
    )
    .await?;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&missing.body, "otp", "invalid_format"));
    let malformed = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        r#"{"name":"Shape Owner","email":"shape@example.test","password":"Strong@Pass9","otp":"12a456"}"#,
        address,
    )
    .await?;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&malformed.body, "otp", "invalid_format"));
    let weak_body = serde_json::json!({
        "name": "Shape Owner",
        "email": "shape@example.test",
        "password": "weak",
        "otp": otp,
    })
    .to_string();
    let weak = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &weak_body,
        address,
    )
    .await?;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&weak.body, "password", "weak_password"));
    let valid_body = serde_json::json!({
        "name": "Shape Owner",
        "email": "shape@example.test",
        "password": "Strong@Pass9",
        "otp": otp,
    })
    .to_string();
    let valid = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &valid_body,
        address,
    )
    .await?;
    assert_eq!(valid.status, StatusCode::CREATED);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn five_bad_codes_stay_exhausted_after_resend(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.resend_cooldown = Duration::ZERO;
    config.limits.register_per_minute = 20;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 34]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"attempts@example.test"}"#,
        address,
    )
    .await?;
    let first = code(&mut mail).await?;
    let wrong = if first == "000000" {
        "000001"
    } else {
        "000000"
    };
    for _ in 0..5 {
        let reply = common::send(
            &app,
            Method::POST,
            "/api/auth/register",
            None,
            &serde_json::json!({
                "name": "Attempt Owner",
                "email": "attempts@example.test",
                "password": "Strong@Pass9",
                "otp": wrong,
            })
            .to_string(),
            address,
        )
        .await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(has_error(&reply.body, "otp", "invalid_otp"));
    }
    common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"attempts@example.test"}"#,
        address,
    )
    .await?;
    let second = code(&mut mail).await?;
    let reply = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &serde_json::json!({
            "name": "Attempt Owner",
            "email": "attempts@example.test",
            "password": "Strong@Pass9",
            "otp": second,
        })
        .to_string(),
        address,
    )
    .await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&reply.body, "otp", "invalid_otp"));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn concurrent_registration_consumes_code_once(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.limits.register_per_minute = 20;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 35]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"race@example.test"}"#,
        address,
    )
    .await?;
    let otp = code(&mut mail).await?;
    let barrier = std::sync::Arc::new(Barrier::new(10));
    let mut tasks = JoinSet::new();
    for _ in 0..10 {
        let app = app.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        let body = serde_json::json!({
            "name": "Race Owner",
            "email": "race@example.test",
            "password": "Strong@Pass9",
            "otp": otp,
        })
        .to_string();
        tasks.spawn(async move {
            barrier.wait().await;
            common::send(
                &app,
                Method::POST,
                "/api/auth/register",
                None,
                &body,
                address,
            )
            .await
        });
    }
    let mut created = 0;
    let mut invalid = 0;
    while let Some(result) = tasks.join_next().await {
        match result??.status {
            StatusCode::CREATED => created += 1,
            StatusCode::BAD_REQUEST => invalid += 1,
            status => return Err(format!("unexpected register status: {status}").into()),
        }
    }
    assert_eq!(created, 1);
    assert_eq!(invalid, 9);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn parallel_bad_codes_exhaust_registration_attempts(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.limits.register_per_minute = 40;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 68]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"parallel-guesses@example.test"}"#,
        address,
    )
    .await?;
    let otp = code(&mut mail).await?;
    let wrong = if otp == "000000" { "000001" } else { "000000" };
    let barrier = std::sync::Arc::new(Barrier::new(20));
    let mut tasks = JoinSet::new();
    for _ in 0..20 {
        let app = app.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        let body = serde_json::json!({
            "name": "Parallel Owner",
            "email": "parallel-guesses@example.test",
            "password": "Strong@Pass9",
            "otp": wrong,
        })
        .to_string();
        tasks.spawn(async move {
            barrier.wait().await;
            common::send(
                &app,
                Method::POST,
                "/api/auth/register",
                None,
                &body,
                address,
            )
            .await
        });
    }
    while let Some(result) = tasks.join_next().await {
        let reply = result??;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(has_error(&reply.body, "otp", "invalid_otp"));
    }

    let correct = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &serde_json::json!({
            "name": "Parallel Owner",
            "email": "parallel-guesses@example.test",
            "password": "Strong@Pass9",
            "otp": otp,
        })
        .to_string(),
        address,
    )
    .await?;
    assert_eq!(correct.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&correct.body, "otp", "invalid_otp"));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn registration_modes_control_route_presence_and_duplicate_behavior(
    pool: PgPool,
) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut closed_config = common::config();
    closed_config.registration = Registration::Closed;
    let closed = Kit::new(closed_config, pool.clone(), common::redis().await?, None)?;
    let closed_app = app(&closed);
    for path in ["/api/auth/register", "/api/auth/register/otp"] {
        assert_eq!(
            common::send(
                &closed_app,
                Method::POST,
                path,
                None,
                "{}",
                common::address([192, 0, 2, 36]),
            )
            .await?
            .status,
            StatusCode::NOT_FOUND
        );
    }

    let mut open_config = common::config();
    open_config.registration = Registration::Open;
    let open = Kit::new(open_config, pool.clone(), common::redis().await?, None)?;
    let open_app = app(&open);
    assert_eq!(
        common::send(
            &open_app,
            Method::POST,
            "/api/auth/register/otp",
            None,
            "{}",
            common::address([192, 0, 2, 37]),
        )
        .await?
        .status,
        StatusCode::NOT_FOUND
    );
    let body = r#"{"name":"Open Owner","email":"open-owner@example.test","password":"Strong@Pass9","otp":"ignored"}"#;
    assert_eq!(
        common::send(
            &open_app,
            Method::POST,
            "/api/auth/register",
            None,
            body,
            common::address([192, 0, 2, 37]),
        )
        .await?
        .status,
        StatusCode::CREATED
    );
    let duplicate = common::send(
        &open_app,
        Method::POST,
        "/api/auth/register",
        None,
        body,
        common::address([192, 0, 2, 37]),
    )
    .await?;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn resend_inside_cooldown_keeps_first_code_and_sends_no_second_mail(
    pool: PgPool,
) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 38]);
    for _ in 0..2 {
        assert_eq!(
            common::send(
                &app,
                Method::POST,
                "/api/auth/register/otp",
                None,
                r#"{"email":"cooldown@example.test"}"#,
                address,
            )
            .await?
            .status,
            StatusCode::OK
        );
    }
    let otp = code(&mut mail).await?;
    kit.close().await;
    assert!(matches!(
        mail.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    let registered = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &serde_json::json!({
            "name": "Cooldown Owner",
            "email": "cooldown@example.test",
            "password": "Strong@Pass9",
            "otp": otp,
        })
        .to_string(),
        address,
    )
    .await?;
    assert_eq!(registered.status, StatusCode::CREATED);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn later_resend_replaces_the_previous_code(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.resend_cooldown = Duration::ZERO;
    config.limits.register_per_minute = 20;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, mut mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 39]);
    common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        r#"{"email":"replace@example.test"}"#,
        address,
    )
    .await?;
    let old = code(&mut mail).await?;
    let mut current = old.clone();
    for _ in 0..4 {
        common::send(
            &app,
            Method::POST,
            "/api/auth/register/otp",
            None,
            r#"{"email":"replace@example.test"}"#,
            address,
        )
        .await?;
        current = code(&mut mail).await?;
        if current != old {
            break;
        }
    }
    assert_ne!(current, old);
    let stale = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &serde_json::json!({
            "name": "Replace Owner",
            "email": "replace@example.test",
            "password": "Strong@Pass9",
            "otp": old,
        })
        .to_string(),
        address,
    )
    .await?;
    assert_eq!(stale.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&stale.body, "otp", "invalid_otp"));
    let valid = common::send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &serde_json::json!({
            "name": "Replace Owner",
            "email": "replace@example.test",
            "password": "Strong@Pass9",
            "otp": current,
        })
        .to_string(),
        address,
    )
    .await?;
    assert_eq!(valid.status, StatusCode::CREATED);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn registration_routes_share_the_register_ip_limit(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.registration = Registration::OpenWithOtp;
    config.limits.register_per_minute = 2;
    config.limits.auth_per_minute = 1;
    config.password_reset_url = Some("https://example.test/reset".to_owned());
    let (mailer, _mail) = common::recording_mailer(false);
    let kit = Kit::new(config, pool, common::redis().await?, Some(mailer))?;
    let app = app(&kit);
    let address = common::address([192, 0, 2, 40]);
    for path in ["/api/auth/register/otp", "/api/auth/register"] {
        assert_eq!(
            common::send(&app, Method::POST, path, None, "{", address)
                .await?
                .status,
            StatusCode::BAD_REQUEST
        );
    }
    let limited = common::send(
        &app,
        Method::POST,
        "/api/auth/register/otp",
        None,
        "{",
        address,
    )
    .await?;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers.contains_key("retry-after"));
    let auth_group =
        common::send(&app, Method::POST, "/api/auth/login", None, "{", address).await?;
    assert_eq!(auth_group.status, StatusCode::BAD_REQUEST);
    Ok(())
}
