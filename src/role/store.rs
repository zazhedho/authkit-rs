use sqlx::PgExecutor;
use uuid::Uuid;

pub(crate) async fn id_by_name(
    db: impl PgExecutor<'_>,
    name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar!("SELECT id FROM roles WHERE name = $1", name)
        .fetch_optional(db)
        .await
}
