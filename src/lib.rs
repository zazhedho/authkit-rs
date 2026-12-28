#![allow(dead_code)]

mod field;
mod http;
mod page;
mod password;
mod user;

mod config;
mod kit;
mod mail;
pub mod role;

use jsonwebtoken as _;
use sqlx::PgPool;

pub use config::{Config, Limits, Registration};
pub use ipnet::IpNet;
pub use kit::{AccountError, Kit, SetupError};
pub use mail::{MailError, Mailer};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(pool).await
}
