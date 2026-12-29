#![allow(dead_code)]

mod field;
mod http;
mod limit;
mod page;
mod password;
mod user;

mod auth;
mod config;
mod kit;
mod mail;
mod otp;
pub mod role;
mod session;

use sqlx::PgPool;

pub use auth::scope::Scope;
pub use config::{Config, Limits, Registration};
pub use http::guard::{AuthLayer, Guard, can, signed_in};
pub use ipnet::IpNet;
pub use kit::{AccountError, Kit, SetupError};
pub use mail::{MailError, Mailer, SmtpMailer, SmtpOptions, SmtpTls};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(pool).await
}
