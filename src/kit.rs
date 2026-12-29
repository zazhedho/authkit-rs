use std::{
    error::Error as StdError,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{Router, http::Uri};
use redis::aio::ConnectionManager;
use sqlx::PgPool;
#[cfg(feature = "testing")]
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[cfg(feature = "testing")]
use crate::auth::scope::Scope;
use crate::{
    auth::token::Tokens,
    config::{Config, Registration},
    field::{normalize_email, normalize_name},
    http::{
        error::Error,
        guard::{AuthLayer, Authenticator},
    },
    limit::Limiter,
    password::policy::check,
    role::SUPERADMIN,
    session::store::Sessions,
    user::{NewUser, store as user_store},
};

pub enum SetupError {
    ShortSecret,
    MissingAppName,
    OtpNeedsMailer,
    MailerNeedsResetUrl,
    InvalidResetUrl,
}

impl fmt::Debug for SetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ShortSecret => "SetupError::ShortSecret",
            Self::MissingAppName => "SetupError::MissingAppName",
            Self::OtpNeedsMailer => "SetupError::OtpNeedsMailer",
            Self::MailerNeedsResetUrl => "SetupError::MailerNeedsResetUrl",
            Self::InvalidResetUrl => "SetupError::InvalidResetUrl",
        })
    }
}

impl fmt::Display for SetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ShortSecret => "JWT secret must contain at least 32 characters",
            Self::MissingAppName => "application name is required",
            Self::OtpNeedsMailer => "OTP registration requires a mailer",
            Self::MailerNeedsResetUrl => "a mailer requires a password reset URL",
            Self::InvalidResetUrl => {
                "password reset URL must be an absolute HTTP or HTTPS URL without a fragment"
            }
        })
    }
}

impl StdError for SetupError {}

pub enum AccountError {
    Invalid(String),
    EmailTaken,
    NotFound,
    Database(sqlx::Error),
    Redis(redis::RedisError),
    Internal(Box<dyn StdError + Send + Sync + 'static>),
}

impl fmt::Debug for AccountError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid(_) => "AccountError::Invalid(..)",
            Self::EmailTaken => "AccountError::EmailTaken",
            Self::NotFound => "AccountError::NotFound",
            Self::Database(_) => "AccountError::Database(..)",
            Self::Redis(_) => "AccountError::Redis(..)",
            Self::Internal(_) => "AccountError::Internal(..)",
        })
    }
}

impl fmt::Display for AccountError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid(message) => message,
            Self::EmailTaken => "email is already in use",
            Self::NotFound => "account or role was not found",
            Self::Database(_) => "database operation failed",
            Self::Redis(_) => "Redis operation failed",
            Self::Internal(_) => "internal account operation failed",
        })
    }
}

impl StdError for AccountError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Redis(error) => Some(error),
            Self::Internal(error) => Some(&**error),
            Self::Invalid(_) | Self::EmailTaken | Self::NotFound => None,
        }
    }
}

#[derive(Clone)]
pub struct Kit {
    config: Config,
    pool: PgPool,
    redis: ConnectionManager,
    authenticator: Arc<Authenticator>,
    mailer: Option<Arc<dyn crate::mail::Mailer>>,
    warned_non_noeviction: Arc<AtomicBool>,
}

impl Kit {
    pub fn new(
        config: Config,
        pool: PgPool,
        redis: ConnectionManager,
        mailer: Option<Arc<dyn crate::mail::Mailer>>,
    ) -> Result<Self, SetupError> {
        if config.jwt_secret.chars().count() < 32 {
            return Err(SetupError::ShortSecret);
        }
        if config.app_name.trim().is_empty() {
            return Err(SetupError::MissingAppName);
        }
        if config.registration == Registration::OpenWithOtp && mailer.is_none() {
            return Err(SetupError::OtpNeedsMailer);
        }
        if mailer.is_some() && config.password_reset_url.is_none() {
            return Err(SetupError::MailerNeedsResetUrl);
        }
        if config
            .password_reset_url
            .as_deref()
            .is_some_and(|url| !valid_reset_url(url))
        {
            return Err(SetupError::InvalidResetUrl);
        }
        let tokens = Tokens::new(&config).map_err(|_| SetupError::ShortSecret)?;
        let sessions = Sessions::new(&config, redis.clone());
        let limiter = Limiter::new(&config, redis.clone());
        let authenticator = Arc::new(Authenticator::new(
            &config,
            tokens,
            sessions,
            pool.clone(),
            crate::password::hasher::Hasher::new(4),
            limiter,
        ));

        Ok(Self {
            config,
            pool,
            redis,
            authenticator,
            mailer,
            warned_non_noeviction: Arc::new(AtomicBool::new(false)),
        })
    }

    #[cfg(feature = "testing")]
    /// Builds a Kit with lazy loopback connections for isolated tests.
    ///
    /// Call inside a Tokio runtime.
    #[expect(
        clippy::expect_used,
        reason = "the test URLs and configuration are fixed"
    )]
    pub fn for_test(scope: Option<Scope>) -> Self {
        let mut config = Config::new("authkit-test", "authkit-test-secret-long-enough-000");
        config.registration = Registration::Closed;
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://authkit@127.0.0.1:1/authkit")
            .expect("test database URL is valid");
        let redis = redis::Client::open("redis://127.0.0.1:1/0")
            .expect("test Redis URL is valid")
            .get_connection_manager_lazy(redis::aio::ConnectionManagerConfig::new())
            .expect("test Redis connection manager config is valid");
        let mut kit = Self::new(config, pool, redis, None).expect("test Kit config is valid");
        Arc::get_mut(&mut kit.authenticator)
            .expect("new Kit authenticator is not shared")
            .set_test_scope(scope);
        kit
    }

    pub fn layer(&self) -> AuthLayer {
        AuthLayer::new(Arc::clone(&self.authenticator))
    }

    pub fn routes(&self) -> Router {
        crate::auth::routes().merge(crate::session::handler::routes())
    }

    /// Sets an account password and ends all of its sessions.
    ///
    /// A Redis error means the password has already changed.
    pub async fn set_password(&self, email: &str, password: &str) -> Result<(), AccountError> {
        let email =
            normalize_email(email).map_err(|error| account_error(Error::Invalid(vec![error])))?;
        let mut credentials = user_store::credentials(&self.pool, &email)
            .await
            .map_err(|error| account_error(error.into()))?
            .ok_or(AccountError::NotFound)?;
        check("password", password, &credentials.name, &email)
            .map_err(|error| account_error(Error::Invalid(vec![error])))?;
        if self
            .authenticator
            .hasher
            .verify(password.to_owned(), Some(credentials.password_hash.clone()))
            .await
            .map_err(account_error)?
        {
            return Err(AccountError::Invalid(
                "password must differ from the current password".to_owned(),
            ));
        }
        let password_hash = self
            .authenticator
            .hasher
            .hash(password.to_owned())
            .await
            .map_err(account_error)?;

        for attempt in 0..3 {
            if user_store::set_password(
                &self.pool,
                credentials.user_id,
                credentials.auth_version,
                &password_hash,
            )
            .await
            .map_err(|error| account_error(error.into()))?
            .is_some()
            {
                tracing::info!(user_id = %credentials.user_id, "password set by server command");
                self.authenticator
                    .sessions
                    .delete_all(credentials.user_id, None)
                    .await
                    .map_err(account_error)?;
                self.authenticator
                    .limiter
                    .clear(None, Some(&email))
                    .await
                    .map_err(account_error)?;
                return Ok(());
            }

            credentials = user_store::credentials(&self.pool, &email)
                .await
                .map_err(|error| account_error(error.into()))?
                .ok_or(AccountError::NotFound)?;
            check("password", password, &credentials.name, &email)
                .map_err(|error| account_error(Error::Invalid(vec![error])))?;
            if self
                .authenticator
                .hasher
                .verify(password.to_owned(), Some(credentials.password_hash.clone()))
                .await
                .map_err(account_error)?
            {
                return Err(AccountError::Invalid(
                    "password must differ from the current password".to_owned(),
                ));
            }
            if attempt == 2 {
                return Err(AccountError::Internal(Box::new(std::io::Error::other(
                    "password changed concurrently",
                ))));
            }
        }

        Err(AccountError::Internal(Box::new(std::io::Error::other(
            "password update did not complete",
        ))))
    }

    pub async fn ping(&self) -> Result<(), redis::RedisError> {
        let mut connection = self.redis.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut connection)
            .await?;

        let policy = match redis::cmd("CONFIG")
            .arg("GET")
            .arg("maxmemory-policy")
            .query_async::<Vec<String>>(&mut connection)
            .await
        {
            Ok(values) => values.first().zip(values.get(1)).and_then(|(key, value)| {
                key.eq_ignore_ascii_case("maxmemory-policy")
                    .then(|| value.clone())
            }),
            Err(_) => None,
        };
        report_maxmemory_policy(policy.as_deref(), &self.warned_non_noeviction);
        Ok(())
    }

    pub async fn create_superadmin(
        &self,
        name: &str,
        email: &str,
        password: &str,
    ) -> Result<Uuid, AccountError> {
        let name =
            normalize_name(name).map_err(|error| account_error(Error::Invalid(vec![error])))?;
        let email =
            normalize_email(email).map_err(|error| account_error(Error::Invalid(vec![error])))?;
        check("password", password, &name, &email)
            .map_err(|error| account_error(Error::Invalid(vec![error])))?;
        let password_hash = self
            .authenticator
            .hasher
            .hash(password.to_owned())
            .await
            .map_err(account_error)?;

        user_store::insert(
            &self.pool,
            &NewUser {
                name,
                email,
                password_hash,
                role_id: SUPERADMIN,
            },
        )
        .await
        .map_err(account_error)
    }
}

fn account_error(error: Error) -> AccountError {
    match error {
        Error::Invalid(errors) => AccountError::Invalid(
            errors
                .into_iter()
                .map(|error| error.message)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        Error::Conflict(_) => AccountError::EmailTaken,
        Error::Internal(source) => match source.downcast::<sqlx::Error>() {
            Ok(error) => AccountError::Database(*error),
            Err(source) => AccountError::Internal(source),
        },
        Error::Unavailable(source) => match source.downcast::<redis::RedisError>() {
            Ok(error) => AccountError::Redis(*error),
            Err(source) => AccountError::Internal(source),
        },
        _ => AccountError::Internal(Box::new(std::io::Error::other("account operation failed"))),
    }
}

fn report_maxmemory_policy(policy: Option<&str>, warned: &AtomicBool) {
    match policy {
        Some(policy) if policy.eq_ignore_ascii_case("noeviction") => {}
        Some(_) if !warned.swap(true, Ordering::Relaxed) => {
            tracing::warn!("Redis maxmemory-policy is not noeviction");
        }
        Some(_) => {}
        None => tracing::debug!("Redis maxmemory-policy could not be read"),
    }
}

fn valid_reset_url(value: &str) -> bool {
    if value.contains('#') {
        return false;
    }
    let Ok(uri) = value.parse::<Uri>() else {
        return false;
    };
    uri.scheme_str().is_some_and(|scheme| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    }) && uri
        .authority()
        .is_some_and(|authority| !authority.host().is_empty())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::report_maxmemory_policy;

    #[test]
    fn reports_a_readable_unsafe_policy_once() {
        let warned = AtomicBool::new(false);
        report_maxmemory_policy(None, &warned);
        assert!(!warned.load(Ordering::Relaxed));
        report_maxmemory_policy(Some("noeviction"), &warned);
        assert!(!warned.load(Ordering::Relaxed));
        report_maxmemory_policy(Some("allkeys-lru"), &warned);
        assert!(warned.load(Ordering::Relaxed));
        report_maxmemory_policy(Some("volatile-lru"), &warned);
        assert!(warned.load(Ordering::Relaxed));
    }

    #[test]
    fn hides_mail_error_sources_from_debug_and_display() {
        let mail_error = crate::mail::MailError::new("smtp transport unavailable");
        assert_eq!(
            mail_error.to_string(),
            "mail operation failed: smtp transport unavailable"
        );
        assert!(std::error::Error::source(&mail_error).is_none());
    }

    #[test]
    fn account_errors_display_input_messages_and_expose_operational_causes() {
        use std::error::Error;

        let invalid = super::AccountError::Invalid("email is invalid".to_owned());
        assert_eq!(invalid.to_string(), "email is invalid");

        let database = super::AccountError::Database(sqlx::Error::RowNotFound);
        assert_eq!(database.to_string(), "database operation failed");
        assert!(database.source().is_some());

        let redis = super::AccountError::Redis(redis::RedisError::from(std::io::Error::other(
            "redis unavailable",
        )));
        assert_eq!(redis.to_string(), "Redis operation failed");
        assert!(redis.source().is_some());

        let internal =
            super::AccountError::Internal(Box::new(std::io::Error::other("internal failure")));
        assert_eq!(internal.to_string(), "internal account operation failed");
        assert!(internal.source().is_some());
    }
}
