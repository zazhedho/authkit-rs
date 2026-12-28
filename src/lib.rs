#![allow(dead_code)]

mod field;
mod http;
mod page;
mod password;

pub mod role;

use jsonwebtoken as _;
use sqlx::PgPool;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(pool).await
}

async fn sqlx_compile_proof(pool: &PgPool) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar!("SELECT count(*) FROM users")
        .fetch_one(pool)
        .await
}
