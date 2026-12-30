use authkit::role::{ADMIN, SUPERADMIN, USER};
use sqlx::PgPool;
use uuid::Uuid;

async fn table_exists(pool: &PgPool, table: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.tables
            WHERE table_schema = 'public' AND table_name = $1
        )",
    )
    .bind(table)
    .fetch_one(pool)
    .await
}

async fn role_names(pool: &PgPool) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT name FROM roles ORDER BY name")
        .fetch_all(pool)
        .await
}

async fn permissions_of(pool: &PgPool, role_name: &str) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT p.resource || ':' || p.action
         FROM roles r
         JOIN role_permissions rp ON rp.role_id = r.id
         JOIN permissions p ON p.id = rp.permission_id
         WHERE r.name = $1
         ORDER BY p.resource, p.action",
    )
    .bind(role_name)
    .fetch_all(pool)
    .await
}

async fn insert_user(pool: &PgPool, id: Uuid, email: &str) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO users (id, name, email, password_hash, role_id)
         VALUES ($1, 'Test User', $2, 'test-hash', $3)",
    )
    .bind(id)
    .bind(email)
    .bind(USER)
    .execute(pool)
    .await?;

    Ok(())
}

#[sqlx::test(migrations = false)]
async fn authkit_schema_is_isolated_seeded_and_reversible(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    authkit::migrate(&pool).await?;
    authkit::migrate(&pool).await?;

    assert!(table_exists(&pool, "_authkit_migrations").await?);
    assert!(!table_exists(&pool, "_sqlx_migrations").await?);
    assert_eq!(role_names(&pool).await?, ["admin", "superadmin", "user"]);
    assert_eq!(
        permissions_of(&pool, "admin").await?,
        [
            "roles:view",
            "users:create",
            "users:delete",
            "users:list",
            "users:update",
            "users:view"
        ]
    );

    for (id, name) in [(ADMIN, "admin"), (SUPERADMIN, "superadmin"), (USER, "user")] {
        let persisted_id: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = $1")
            .bind(name)
            .fetch_one(&pool)
            .await?;
        assert_eq!(persisted_id, id);
    }

    let mut project_migrator = sqlx::migrate!("./tests/project_migrations");
    project_migrator.dangerous_set_table_name("_sqlx_migrations");
    project_migrator.run(&pool).await?;
    assert!(table_exists(&pool, "_sqlx_migrations").await?);
    assert!(table_exists(&pool, "project_migration_probe").await?);

    let first_id = Uuid::from_u128(101);
    insert_user(&pool, first_id, "same@example.test").await?;
    let duplicate = insert_user(&pool, Uuid::from_u128(102), "same@example.test").await;
    let constraint = duplicate
        .as_ref()
        .err()
        .and_then(sqlx::Error::as_database_error)
        .and_then(|error| error.constraint());
    assert_eq!(constraint, Some("users_email_key"));

    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(first_id)
        .execute(&pool)
        .await?;
    insert_user(&pool, Uuid::from_u128(103), "same@example.test").await?;

    sqlx::migrate!().undo(&pool, 0).await?;
    assert!(!table_exists(&pool, "users").await?);
    assert!(!table_exists(&pool, "roles").await?);

    authkit::migrate(&pool).await?;
    assert!(table_exists(&pool, "users").await?);
    assert_eq!(role_names(&pool).await?, ["admin", "superadmin", "user"]);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn permission_names_cannot_hold_the_separator(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    authkit::migrate(&pool).await?;
    for (resource, action, constraint) in [
        ("a:b", "c", Some("permissions_name_check")),
        ("a", "b:c", Some("permissions_name_check")),
        ("", "c", Some("permissions_name_check")),
        ("a", "", Some("permissions_name_check")),
        ("a.b", "c-d", None),
    ] {
        let result =
            sqlx::query("INSERT INTO permissions (id, resource, action) VALUES ($1, $2, $3)")
                .bind(Uuid::now_v7())
                .bind(resource)
                .bind(action)
                .execute(&pool)
                .await;
        let violated = result
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .and_then(|error| error.constraint());
        assert_eq!(violated, constraint, "{resource:?} {action:?}");
    }
    Ok(())
}
