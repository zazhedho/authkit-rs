#![allow(dead_code)]

use std::error::Error;

use authkit::{Config, Kit, Registration};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use sqlx::PgPool;
use uuid::Uuid;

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
        .get_connection_manager()
        .await
        .map_err(|_| std::io::Error::other("cannot connect to test Redis").into())
}

pub async fn database() -> Result<PgPool, Box<dyn Error + Send + Sync>> {
    let url = std::env::var("AUTHKIT_DATABASE_URL")?;
    PgPool::connect(&url).await.map_err(Into::into)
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
