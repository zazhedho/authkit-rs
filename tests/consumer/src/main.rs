use std::error::Error;

use authkit::{Config, Kit, Registration};
use axum::Router;
use redis::aio::ConnectionManagerConfig;
use sqlx::postgres::PgPoolOptions;

fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let pool = PgPoolOptions::new().connect_lazy("postgres://authkit@127.0.0.1:1/authkit")?;
    let redis = redis::Client::open("redis://127.0.0.1:1/0")?
        .get_connection_manager_lazy(ConnectionManagerConfig::new())?;
    let mut config = Config::new("authkit-consumer", "consumer-test-secret-long-enough-for-hs256");
    config.registration = Registration::Closed;
    let kit = Kit::new(config, pool, redis, None)?;
    let _router = Router::new()
        .nest("/api", kit.routes())
        .layer(kit.layer());

    let _ = authkit::role::USER;
    let _query = sqlx::query!(
        "SELECT id, note FROM consumer_records WHERE id = $1",
        1_i64
    );
    Ok(())
}
