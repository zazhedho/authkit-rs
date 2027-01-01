use std::{error::Error, future::Future, sync::Arc, time::Duration};

use authkit::{
    AccountError, AuthLayer, Config, Guard, IpNet, Kit, Limits, MailError, Mailer, Registration,
    Scope, SetupError, SmtpMailer, SmtpOptions, SmtpTls, can, migrate, signed_in,
};
use axum::Router;
use redis::aio::ConnectionManagerConfig;
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::Layer;
use uuid::Uuid;

struct TestMailer;
type KitFactory = fn(
    Config,
    PgPool,
    redis::aio::ConnectionManager,
    Option<Arc<dyn Mailer>>,
) -> Result<Kit, SetupError>;

#[async_trait::async_trait]
impl Mailer for TestMailer {
    async fn send_otp(&self, _: &str, _: &str, _: Duration) -> Result<(), MailError> {
        Ok(())
    }

    async fn send_password_reset(&self, _: &str, _: &str, _: Duration) -> Result<(), MailError> {
        Ok(())
    }
}

fn future_output<F, T>(_: F)
where
    F: Future<Output = T>,
{
}

fn accept_ipnet(_: IpNet) {}
fn accept_scope(_: Scope) {}

#[tokio::test]
async fn public_api_is_available_with_stable_types() -> Result<(), Box<dyn Error + Send + Sync>> {
    let pool = PgPoolOptions::new().connect_lazy("postgres://authkit@127.0.0.1:1/authkit")?;
    let redis = redis::Client::open("redis://127.0.0.1:1/0")?
        .get_connection_manager_lazy(ConnectionManagerConfig::new())?;
    let mut config = Config::new(
        "authkit-api-test",
        "authkit-api-test-secret-long-enough-000",
    );
    config.registration = Registration::Closed;
    let kit = Kit::new(config.clone(), pool.clone(), redis, None)?;

    let _: KitFactory = Kit::new;
    let _: fn(&Kit) -> AuthLayer = Kit::layer;
    let _: fn(&Kit) -> Router = Kit::routes;
    let _: fn() -> Guard = signed_in;
    let _: fn(&'static str, &'static str) -> Guard = can;
    let _: fn(Scope) = accept_scope;
    let _: fn(&Scope, &str, &str) -> bool = Scope::has;

    let _: [Registration; 3] = [
        Registration::Closed,
        Registration::Open,
        Registration::OpenWithOtp,
    ];
    let _: &String = &config.app_name;
    let _: &String = &config.jwt_secret;
    let _: &Registration = &config.registration;
    let _: &Option<String> = &config.password_reset_url;
    let _: &Option<String> = &config.web_origin;
    assert!(config.web_origin.is_none());
    let _: &Vec<IpNet> = &config.trusted_proxies;
    let _: &Duration = &config.access_ttl;
    let _: &Duration = &config.refresh_ttl;
    let _: &Duration = &config.session_max_ttl;
    let _: &Duration = &config.otp_ttl;
    let _: &Duration = &config.reset_ttl;
    let _: &Duration = &config.resend_cooldown;
    let limits: &Limits = &config.limits;
    let _: u32 = limits.pair_failures;
    let _: Duration = limits.pair_window;
    let _: Duration = limits.pair_block;
    let _: u32 = limits.email_failures;
    let _: Duration = limits.email_window;
    let _: Duration = limits.email_max_delay;
    let _: u32 = limits.register_per_minute;
    let _: u32 = limits.auth_per_minute;
    let _: fn(IpNet) = accept_ipnet;

    let _: Uuid = authkit::role::SUPERADMIN;
    let _: Uuid = authkit::role::ADMIN;
    let _: Uuid = authkit::role::USER;

    let _: [SetupError; 6] = [
        SetupError::ShortSecret,
        SetupError::MissingAppName,
        SetupError::OtpNeedsMailer,
        SetupError::MailerNeedsResetUrl,
        SetupError::InvalidResetUrl,
        SetupError::InvalidWebOrigin,
    ];
    let _: [AccountError; 6] = [
        AccountError::Invalid(String::new()),
        AccountError::EmailTaken,
        AccountError::NotFound,
        AccountError::Database(sqlx::Error::RowNotFound),
        AccountError::Redis(redis::RedisError::from(std::io::Error::other("test"))),
        AccountError::Internal(Box::new(std::io::Error::other("test"))),
    ];

    let _: fn(&'static str) -> MailError = MailError::new;
    let _: fn(SmtpOptions) -> Result<SmtpMailer, MailError> = SmtpMailer::new;
    let _: [SmtpTls; 3] = [SmtpTls::StartTls, SmtpTls::Tls, SmtpTls::None];
    let options = SmtpOptions {
        host: "localhost".to_owned(),
        port: 25,
        username: None,
        password: None,
        from: "no-reply@example.test".to_owned(),
        tls: SmtpTls::None,
        app_name: "Authkit".to_owned(),
    };
    let _: &String = &options.host;
    let _: &u16 = &options.port;
    let _: &Option<String> = &options.username;
    let _: &Option<String> = &options.password;
    let _: &String = &options.from;
    let _: &SmtpTls = &options.tls;
    let _: &String = &options.app_name;
    let smtp = SmtpMailer::new(options)?;
    let _: Arc<dyn Mailer> = Arc::new(smtp);
    let _: Arc<dyn Mailer> = Arc::new(TestMailer);

    future_output::<_, Result<(), sqlx::migrate::MigrateError>>(migrate(&pool));
    future_output::<_, ()>(kit.close());
    future_output::<_, Result<(), AccountError>>(kit.set_password("person@example.test", ""));
    future_output::<_, Result<(), redis::RedisError>>(kit.ping());
    future_output::<_, Result<Uuid, AccountError>>(kit.create_superadmin(
        "Test User",
        "person@example.test",
        "",
    ));

    let _service = kit.layer().layer(Router::<()>::new());
    let _guarded = signed_in().layer(Router::<()>::new());
    let _permission_guard = can("products", "create");
    kit.close().await;

    Ok(())
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn testing_feature_exposes_scope_and_kit_helpers() {
    let scope = Scope::for_test(&[("products", "create")]);
    let _: Uuid = scope.user_id;
    let _: Uuid = scope.session_id;
    let _: String = scope.name;
    let _: String = scope.email;
    let _: String = scope.role;
    assert!(scope.has("products", "create"));

    let _: fn(&[(&str, &str)]) -> Scope = Scope::for_test;
    let _: fn(Option<Scope>) -> Kit = Kit::for_test;
    let kit = Kit::for_test(None);
    let _: AuthLayer = kit.layer();
    let _: Router = kit.routes();
    kit.close().await;
}
