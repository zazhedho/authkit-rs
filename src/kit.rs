use std::{
    error::Error as StdError,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::http::Uri;
use redis::aio::ConnectionManager;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    config::{Config, Registration},
    field::{normalize_email, normalize_name},
    password::{hasher::Hasher, policy::check},
    role::store as role_store,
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
            Self::Invalid(_) => "account input is invalid",
            Self::EmailTaken => "email is already in use",
            Self::NotFound => "account or role was not found",
            Self::Database(_) => "database operation failed",
            Self::Redis(_) => "Redis operation failed",
            Self::Internal(_) => "internal account operation failed",
        })
    }
}

impl StdError for AccountError {}

#[derive(Clone)]
pub struct Kit {
    config: Config,
    pool: PgPool,
    redis: ConnectionManager,
    mailer: Option<Arc<dyn crate::mail::Mailer>>,
    hasher: Hasher,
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

        Ok(Self {
            config,
            pool,
            redis,
            mailer,
            hasher: Hasher::new(4),
            warned_non_noeviction: Arc::new(AtomicBool::new(false)),
        })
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
        let name = normalize_name(name).map_err(|error| AccountError::Invalid(error.message))?;
        let email = normalize_email(email).map_err(|error| AccountError::Invalid(error.message))?;
        check("password", password, &name, &email)
            .map_err(|error| AccountError::Invalid(error.message))?;
        let role_id = role_store::id_by_name(&self.pool, "superadmin")
            .await
            .map_err(AccountError::Database)?
            .ok_or(AccountError::NotFound)?;
        let password_hash = self
            .hasher
            .hash(password.to_owned())
            .await
            .map_err(|error| {
                let source = match error {
                    crate::http::error::Error::Internal(source) => source,
                    _ => Box::new(std::io::Error::other("password hashing failed"))
                        as Box<dyn StdError + Send + Sync>,
                };
                AccountError::Internal(source)
            })?;

        user_store::insert(
            &self.pool,
            &NewUser {
                name,
                email,
                password_hash,
                role_id,
            },
        )
        .await
        .map_err(|error| match error {
            user_store::Error::Conflict("email") => AccountError::EmailTaken,
            user_store::Error::Conflict(_) => {
                AccountError::Invalid("account conflicts with existing data".to_owned())
            }
            user_store::Error::Database(error) => AccountError::Database(error),
        })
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
        let secret = "recipient@example.test";
        let mail_error = crate::mail::MailError::new(std::io::Error::other(secret));
        assert!(!format!("{mail_error:?}").contains(secret));
        assert!(!mail_error.to_string().contains(secret));

        let account_error = super::AccountError::Internal(Box::new(std::io::Error::other(secret)));
        assert!(!format!("{account_error:?}").contains(secret));
        assert!(!account_error.to_string().contains(secret));
    }
}
