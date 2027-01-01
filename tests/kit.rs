mod common;

use std::{error::Error, sync::Arc, time::Duration};

use async_trait::async_trait;
use authkit::{AccountError, Config, Kit, MailError, Mailer, Registration, SetupError};
use sqlx::PgPool;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

struct TestMailer;

#[async_trait]
impl Mailer for TestMailer {
    async fn send_otp(&self, _: &str, _: &str, _: Duration) -> Result<(), MailError> {
        Ok(())
    }

    async fn send_password_reset(&self, _: &str, _: &str, _: Duration) -> Result<(), MailError> {
        Ok(())
    }
}

#[test]
fn config_has_the_documented_defaults() {
    let config = Config::new(common::app_name(), "x".repeat(32));
    assert_eq!(config.registration, Registration::OpenWithOtp);
    assert_eq!(config.access_ttl, Duration::from_secs(15 * 60));
    assert_eq!(config.refresh_ttl, Duration::from_secs(7 * 24 * 60 * 60));
    assert_eq!(
        config.session_max_ttl,
        Duration::from_secs(30 * 24 * 60 * 60)
    );
    assert_eq!(config.otp_ttl, Duration::from_secs(5 * 60));
    assert_eq!(config.reset_ttl, Duration::from_secs(15 * 60));
    assert_eq!(config.resend_cooldown, Duration::from_secs(60));
    assert!(config.password_reset_url.is_none());
    assert!(config.web_origin.is_none());
    assert!(config.trusted_proxies.is_empty());
    assert_eq!(config.limits.pair_failures, 5);
    assert_eq!(config.limits.pair_window, Duration::from_secs(60));
    assert_eq!(config.limits.pair_block, Duration::from_secs(5 * 60));
    assert_eq!(config.limits.email_failures, 5);
    assert_eq!(config.limits.email_window, Duration::from_secs(15 * 60));
    assert_eq!(config.limits.email_max_delay, Duration::from_secs(60));
    assert_eq!(config.limits.register_per_minute, 5);
    assert_eq!(config.limits.auth_per_minute, 30);
}

#[sqlx::test(migrations = false)]
async fn setup_rejects_each_invalid_configuration(pool: PgPool) -> TestResult {
    let redis = common::redis().await?;

    let error = Kit::new(
        Config::new(common::app_name(), "x".repeat(31)),
        pool.clone(),
        redis.clone(),
        None,
    );
    assert!(matches!(error, Err(SetupError::ShortSecret)));

    let error = Kit::new(
        Config::new(" \t ", "x".repeat(32)),
        pool.clone(),
        redis.clone(),
        None,
    );
    assert!(matches!(error, Err(SetupError::MissingAppName)));

    let error = Kit::new(
        Config::new(common::app_name(), "x".repeat(32)),
        pool.clone(),
        redis.clone(),
        None,
    );
    assert!(matches!(error, Err(SetupError::OtpNeedsMailer)));

    let error = Kit::new(
        common::config(),
        pool.clone(),
        redis.clone(),
        Some(Arc::new(TestMailer)),
    );
    assert!(matches!(error, Err(SetupError::MailerNeedsResetUrl)));

    let mut valid_mail_config = common::config();
    valid_mail_config.password_reset_url = Some("https://example.test/password/reset".to_owned());
    assert!(
        Kit::new(
            valid_mail_config,
            pool.clone(),
            redis.clone(),
            Some(Arc::new(TestMailer)),
        )
        .is_ok()
    );

    for url in [
        "/reset",
        "ftp://example.test/reset",
        "https://example.test/reset#token",
    ] {
        let mut config = common::config();
        config.password_reset_url = Some(url.to_owned());
        let error = Kit::new(config, pool.clone(), redis.clone(), None);
        assert!(matches!(error, Err(SetupError::InvalidResetUrl)));
    }

    Ok(())
}

#[tokio::test]
async fn setup_validates_web_origin_without_echoing_it() -> TestResult {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://authkit@127.0.0.1:1/authkit")?;
    let redis = redis::Client::open("redis://127.0.0.1:1/0")?
        .get_connection_manager_lazy(redis::aio::ConnectionManagerConfig::new())?;
    let mut config = common::config();
    let invalid = "https://a.test/private";
    config.web_origin = Some(invalid.to_owned());
    let error = Kit::new(config.clone(), pool.clone(), redis.clone(), None)
        .err()
        .ok_or("invalid web origin was accepted")?;
    assert!(matches!(error, SetupError::InvalidWebOrigin));
    assert!(!error.to_string().contains(invalid));
    assert!(!format!("{error:?}").contains(invalid));

    config.web_origin = Some("https://keelwatch.imyourz.com".to_owned());
    assert!(Kit::new(config, pool, redis, None).is_ok());
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn ping_checks_redis_without_requiring_config_access(pool: PgPool) -> TestResult {
    let kit = Kit::new(common::config(), pool, common::redis().await?, None)?;
    kit.ping().await?;
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn create_superadmin_normalizes_email_and_never_promotes_an_existing_user(
    pool: PgPool,
) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool.clone(), common::redis().await?, None)?;

    let id = kit
        .create_superadmin("Operations", " Owner@Example.test ", "Strong@Pass9")
        .await?;
    assert_eq!(id.get_version_num(), 7);
    assert!(matches!(
        kit.create_superadmin("Other", "owner@example.test", "Strong@Pass9")
            .await,
        Err(AccountError::EmailTaken)
    ));

    let existing = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, name, email, password_hash, role_id)
         VALUES ($1, 'Existing User', 'staff@example.test', 'test-hash', $2)",
    )
    .bind(existing)
    .bind(authkit::role::USER)
    .execute(&pool)
    .await?;
    assert!(matches!(
        kit.create_superadmin("Staff", "STAFF@example.test", "Strong@Pass9")
            .await,
        Err(AccountError::EmailTaken)
    ));
    let role_id: Uuid = sqlx::query_scalar("SELECT role_id FROM users WHERE id = $1")
        .bind(existing)
        .fetch_one(&pool)
        .await?;
    assert_eq!(role_id, authkit::role::USER);

    assert!(matches!(
        kit.create_superadmin("New User", "weak@example.test", "short")
            .await,
        Err(AccountError::Invalid(_))
    ));

    let rejected_email = "private-invalid-email";
    let email_error = kit
        .create_superadmin("Operations", rejected_email, "Strong@Pass9")
        .await
        .err()
        .ok_or("invalid email was accepted")?;
    assert!(!email_error.to_string().contains(rejected_email));

    let rejected_password = "weak-password-private";
    let password_error = kit
        .create_superadmin("Operations", "private@example.test", rejected_password)
        .await
        .err()
        .ok_or("weak password was accepted")?;
    assert!(!password_error.to_string().contains(rejected_password));

    pool.close().await;
    let database_error = kit
        .create_superadmin("Operations", "database@example.test", "Strong@Pass9")
        .await
        .err()
        .ok_or("closed database was accepted")?;
    assert!(matches!(database_error, AccountError::Database(_)));
    assert!(std::error::Error::source(&database_error).is_some());

    Ok(())
}
