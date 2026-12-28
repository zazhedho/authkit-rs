use std::error::Error;

use authkit::{Config, Registration};
use redis::aio::ConnectionManager;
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
