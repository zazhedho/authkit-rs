use std::collections::BTreeSet;

use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    field::FieldError,
    http::error::Error,
    page::{Page, PageRequest},
};

use super::{Credentials, Identity, NewUser};

pub(crate) struct Role {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub permissions: BTreeSet<String>,
}

pub(crate) struct User {
    pub id: Uuid,
    pub name: String,
    pub email: String,
    pub role: Role,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

pub(crate) async fn identity(
    db: impl PgExecutor<'_>,
    id: Uuid,
) -> Result<Option<Identity>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT u.id AS user_id, u.name, u.email, u.auth_version,
                r.id AS role_id, r.name AS role,
                array_agg(p.resource || ':' || p.action ORDER BY p.resource, p.action)
                    FILTER (WHERE p.id IS NOT NULL) AS permissions
         FROM users u
         JOIN roles r ON r.id = u.role_id
         LEFT JOIN role_permissions rp ON rp.role_id = r.id
         LEFT JOIN permissions p ON p.id = rp.permission_id
         WHERE u.id = $1 AND u.deleted_at IS NULL
         GROUP BY u.id, r.id",
        id,
    )
    .fetch_optional(db)
    .await?;

    Ok(row.map(|row| Identity {
        user_id: row.user_id,
        name: row.name,
        email: row.email,
        auth_version: row.auth_version,
        role_id: row.role_id,
        role: row.role,
        permissions: row.permissions.unwrap_or_default().into_iter().collect(),
    }))
}

pub(crate) async fn role(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Role>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT r.id, r.name, r.display_name,
                array_agg(p.resource || ':' || p.action ORDER BY p.resource, p.action)
                    FILTER (WHERE p.id IS NOT NULL) AS permissions
         FROM roles r
         LEFT JOIN role_permissions rp ON rp.role_id = r.id
         LEFT JOIN permissions p ON p.id = rp.permission_id
         WHERE r.id = $1
         GROUP BY r.id",
        id,
    )
    .fetch_optional(db)
    .await?;

    Ok(row.map(|row| Role {
        id: row.id,
        name: row.name,
        display_name: row.display_name,
        permissions: row.permissions.unwrap_or_default().into_iter().collect(),
    }))
}

pub(crate) async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT u.id, u.name, u.email, r.id AS role_id, r.name AS role_name,
                r.display_name AS role_display_name,
                array_agg(p.resource || ':' || p.action ORDER BY p.resource, p.action)
                    FILTER (WHERE p.id IS NOT NULL) AS role_permissions,
                u.created_at, u.updated_at
         FROM users u
         JOIN roles r ON r.id = u.role_id
         LEFT JOIN role_permissions rp ON rp.role_id = r.id
         LEFT JOIN permissions p ON p.id = rp.permission_id
         WHERE u.id = $1 AND u.deleted_at IS NULL
         GROUP BY u.id, r.id",
        id,
    )
    .fetch_optional(db)
    .await?;

    Ok(row.map(|row| User {
        id: row.id,
        name: row.name,
        email: row.email,
        role: Role {
            id: row.role_id,
            name: row.role_name,
            display_name: row.role_display_name,
            permissions: row
                .role_permissions
                .unwrap_or_default()
                .into_iter()
                .collect(),
        },
        created_at: row.created_at,
        updated_at: row.updated_at,
    }))
}

pub(crate) async fn list(
    db: &mut PgConnection,
    request: PageRequest,
    search: Option<&str>,
    include_superadmins: bool,
) -> Result<Page<User>, sqlx::Error> {
    let pattern = search.map(contains_pattern);
    let items = sqlx::query!(
        "SELECT u.id, u.name, u.email, r.id AS role_id, r.name AS role_name,
                r.display_name AS role_display_name,
                array_agg(p.resource || ':' || p.action ORDER BY p.resource, p.action)
                    FILTER (WHERE p.id IS NOT NULL) AS role_permissions,
                u.created_at, u.updated_at
         FROM users u
         JOIN roles r ON r.id = u.role_id
         LEFT JOIN role_permissions rp ON rp.role_id = r.id
         LEFT JOIN permissions p ON p.id = rp.permission_id
         WHERE ($1::boolean OR u.role_id <> $2::uuid)
           AND ($3::text IS NULL OR u.name ILIKE $3 OR u.email ILIKE $3)
           AND u.deleted_at IS NULL
         GROUP BY u.id, r.id
         ORDER BY u.created_at DESC, u.id DESC
         LIMIT $4 OFFSET $5",
        include_superadmins,
        crate::role::SUPERADMIN,
        pattern,
        request.limit(),
        request.offset(),
    )
    .fetch_all(&mut *db)
    .await?
    .into_iter()
    .map(|row| User {
        id: row.id,
        name: row.name,
        email: row.email,
        role: Role {
            id: row.role_id,
            name: row.role_name,
            display_name: row.role_display_name,
            permissions: row
                .role_permissions
                .unwrap_or_default()
                .into_iter()
                .collect(),
        },
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
    .collect();
    let total = sqlx::query_scalar!(
        "SELECT count(*) AS \"count!\"
         FROM users u
         WHERE ($1::boolean OR u.role_id <> $2::uuid)
           AND ($3::text IS NULL OR u.name ILIKE $3 OR u.email ILIKE $3)
           AND u.deleted_at IS NULL",
        include_superadmins,
        crate::role::SUPERADMIN,
        pattern,
    )
    .fetch_one(&mut *db)
    .await?;

    Ok(Page {
        items,
        total,
        request,
    })
}

pub(crate) async fn update(
    db: impl PgExecutor<'_>,
    id: Uuid,
    name: &str,
    role_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query!(
        "UPDATE users SET name = $2, role_id = $3, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL",
        id,
        name,
        role_id,
    )
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub(crate) async fn soft_delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let result = sqlx::query!(
        "UPDATE users SET deleted_at = now(), role_id = $2, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL",
        id,
        crate::role::USER,
    )
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

fn contains_pattern(search: &str) -> String {
    let escaped = search
        .replace('\\', r"\\")
        .replace('%', r"\%")
        .replace('_', r"\_");
    format!("%{escaped}%")
}

pub(crate) async fn credentials(
    db: impl PgExecutor<'_>,
    email: &str,
) -> Result<Option<Credentials>, sqlx::Error> {
    sqlx::query!(
        "SELECT id AS user_id, name, email, password_hash, auth_version
         FROM users
         WHERE email = $1 AND deleted_at IS NULL",
        email,
    )
    .fetch_optional(db)
    .await
    .map(|row| {
        row.map(|row| Credentials {
            user_id: row.user_id,
            name: row.name,
            email: row.email,
            password_hash: row.password_hash,
            auth_version: row.auth_version,
        })
    })
}

pub(crate) async fn credentials_by_id(
    db: impl PgExecutor<'_>,
    id: Uuid,
) -> Result<Option<Credentials>, sqlx::Error> {
    sqlx::query!(
        "SELECT id AS user_id, name, email, password_hash, auth_version
         FROM users
         WHERE id = $1 AND deleted_at IS NULL",
        id,
    )
    .fetch_optional(db)
    .await
    .map(|row| {
        row.map(|row| Credentials {
            user_id: row.user_id,
            name: row.name,
            email: row.email,
            password_hash: row.password_hash,
            auth_version: row.auth_version,
        })
    })
}

pub(crate) async fn update_name(
    db: impl PgExecutor<'_>,
    id: Uuid,
    name: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query!(
        "UPDATE users SET name = $2, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL",
        id,
        name,
    )
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub(crate) async fn insert(db: impl PgExecutor<'_>, user: &NewUser) -> Result<Uuid, Error> {
    let id = Uuid::now_v7();
    let result = sqlx::query!(
        "INSERT INTO users (id, name, email, password_hash, role_id)
         VALUES ($1, $2, $3, $4, $5)",
        id,
        user.name,
        user.email,
        user.password_hash,
        user.role_id,
    )
    .execute(db)
    .await;

    match result {
        Ok(_) => Ok(id),
        Err(error)
            if error
                .as_database_error()
                .and_then(|database_error| database_error.constraint())
                == Some("users_email_key") =>
        {
            Err(Error::Conflict(FieldError {
                field: "email",
                code: "conflict",
                message: "email is already used".to_owned(),
            }))
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn set_password(
    db: impl PgExecutor<'_>,
    id: Uuid,
    expected_version: i64,
    hash: &str,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar!(
        "UPDATE users
         SET password_hash = $3, auth_version = auth_version + 1, updated_at = now()
         WHERE id = $1 AND auth_version = $2 AND deleted_at IS NULL
         RETURNING auth_version",
        id,
        expected_version,
        hash,
    )
    .fetch_optional(db)
    .await
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{credentials, identity, insert, set_password};
    use crate::role::{ADMIN, SUPERADMIN, USER};
    use crate::user::NewUser;
    use sqlx::PgPool;
    use uuid::Uuid;

    async fn insert_user(
        pool: &PgPool,
        id: Uuid,
        email: &str,
        role_id: Uuid,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO users (id, name, email, password_hash, role_id)
             VALUES ($1, 'Test User', $2, 'old-hash', $3)",
        )
        .bind(id)
        .bind(email)
        .bind(role_id)
        .execute(pool)
        .await?;
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn identity_reads_current_role_permissions_and_soft_deletes(
        pool: PgPool,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        crate::migrate(&pool).await?;
        let superadmin_id = Uuid::new_v4();
        let admin_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let deleted_id = Uuid::new_v4();
        insert_user(&pool, superadmin_id, "superadmin@example.test", SUPERADMIN).await?;
        insert_user(&pool, admin_id, "admin@example.test", ADMIN).await?;
        insert_user(&pool, user_id, "user@example.test", USER).await?;
        insert_user(&pool, deleted_id, "deleted@example.test", USER).await?;
        sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
            .bind(deleted_id)
            .execute(&pool)
            .await?;

        let superadmin = identity(&pool, superadmin_id)
            .await?
            .ok_or("missing superadmin")?;
        assert_eq!(superadmin.role, "superadmin");
        assert!(superadmin.permissions.is_empty());
        let admin = identity(&pool, admin_id).await?.ok_or("missing admin")?;
        assert!(admin.permissions.contains("users:list"));
        assert!(admin.permissions.contains("roles:view"));
        let login = credentials(&pool, "admin@example.test")
            .await?
            .ok_or("missing credentials")?;
        assert_eq!(login.user_id, admin_id);
        assert_eq!(login.password_hash, "old-hash");
        assert_eq!(login.auth_version, 0);
        let user = identity(&pool, user_id).await?.ok_or("missing user")?;
        assert_eq!(user.role, "user");
        assert!(user.permissions.is_empty());
        assert!(identity(&pool, deleted_id).await?.is_none());
        assert!(credentials(&pool, "deleted@example.test").await?.is_none());
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn password_update_requires_the_current_version(
        pool: PgPool,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        crate::migrate(&pool).await?;
        let id = Uuid::new_v4();
        insert_user(&pool, id, "version@example.test", USER).await?;

        assert_eq!(set_password(&pool, id, 1, "stale-hash").await?, None);
        let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await?;
        assert_eq!(hash, "old-hash");

        assert_eq!(set_password(&pool, id, 0, "new-hash").await?, Some(1));
        let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await?;
        assert_eq!(hash, "new-hash");
        Ok(())
    }

    #[sqlx::test(migrations = false)]
    async fn duplicate_email_is_a_field_conflict(
        pool: PgPool,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        crate::migrate(&pool).await?;
        let user = NewUser {
            name: "Test User".to_owned(),
            email: "duplicate@example.test".to_owned(),
            password_hash: "test-hash".to_owned(),
            role_id: USER,
        };
        assert!(insert(&pool, &user).await.is_ok());

        let duplicate = insert(&pool, &user).await;
        let Err(crate::http::error::Error::Conflict(error)) = duplicate else {
            return Err("duplicate email was not reported as a field conflict".into());
        };
        assert_eq!(error.field, "email");
        assert_eq!(error.code, "conflict");
        assert_eq!(error.message, "email is already used");
        Ok(())
    }
}
