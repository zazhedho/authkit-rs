use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{field::FieldError, http::error::Error};

pub(crate) struct Role {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    pub is_system: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub permissions: Vec<Permission>,
}

#[derive(FromRow)]
pub(crate) struct Permission {
    pub id: Uuid,
    pub resource: String,
    pub action: String,
    pub description: Option<String>,
}

#[derive(FromRow)]
struct RoleRow {
    id: Uuid,
    name: String,
    display_name: String,
    description: Option<String>,
    is_system: bool,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct RolePermissionRow {
    id: Uuid,
    name: String,
    display_name: String,
    description: Option<String>,
    is_system: bool,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    permission_id: Option<Uuid>,
    permission_resource: Option<String>,
    permission_action: Option<String>,
    permission_description: Option<String>,
}

impl From<RoleRow> for Role {
    fn from(row: RoleRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            display_name: row.display_name,
            description: row.description,
            is_system: row.is_system,
            created_at: row.created_at,
            updated_at: row.updated_at,
            permissions: Vec::new(),
        }
    }
}

pub(crate) async fn list(db: impl PgExecutor<'_>) -> Result<Vec<Role>, sqlx::Error> {
    sqlx::query_as::<_, RoleRow>(
        "SELECT id, name, display_name, description, is_system, created_at, updated_at
         FROM roles ORDER BY name",
    )
    .fetch_all(db)
    .await
    .map(|roles| roles.into_iter().map(Role::from).collect())
}

pub(crate) async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Role>, sqlx::Error> {
    let rows = sqlx::query_as::<_, RolePermissionRow>(
        "SELECT r.id, r.name, r.display_name, r.description, r.is_system,
                r.created_at, r.updated_at, p.id AS permission_id,
                p.resource AS permission_resource, p.action AS permission_action,
                p.description AS permission_description
         FROM roles r
         LEFT JOIN role_permissions rp ON rp.role_id = r.id
         LEFT JOIN permissions p ON p.id = rp.permission_id
         WHERE r.id = $1
         ORDER BY p.resource, p.action",
    )
    .bind(id)
    .fetch_all(db)
    .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let mut role = Role {
        id: first.id,
        name: first.name.clone(),
        display_name: first.display_name.clone(),
        description: first.description.clone(),
        is_system: first.is_system,
        created_at: first.created_at,
        updated_at: first.updated_at,
        permissions: Vec::new(),
    };
    role.permissions = rows
        .into_iter()
        .filter_map(|row| {
            Some(Permission {
                id: row.permission_id?,
                resource: row.permission_resource?,
                action: row.permission_action?,
                description: row.permission_description,
            })
        })
        .collect();
    Ok(Some(role))
}

pub(crate) async fn permissions(db: impl PgExecutor<'_>) -> Result<Vec<Permission>, sqlx::Error> {
    sqlx::query_as::<_, Permission>(
        "SELECT id, resource, action, description FROM permissions
         ORDER BY resource, action",
    )
    .fetch_all(db)
    .await
}

pub(crate) async fn permissions_by_ids(
    db: impl PgExecutor<'_>,
    ids: Vec<Uuid>,
) -> Result<Vec<Permission>, sqlx::Error> {
    sqlx::query_as::<_, Permission>(
        "SELECT id, resource, action, description FROM permissions
         WHERE id = ANY($1) ORDER BY resource, action",
    )
    .bind(ids)
    .fetch_all(db)
    .await
}

pub(crate) async fn insert(
    db: impl PgExecutor<'_>,
    name: &str,
    display_name: &str,
    description: Option<&str>,
) -> Result<Uuid, Error> {
    let id = Uuid::now_v7();
    match sqlx::query(
        "INSERT INTO roles (id, name, display_name, description)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(name)
    .bind(display_name)
    .bind(description)
    .execute(db)
    .await
    {
        Ok(_) => Ok(id),
        Err(error)
            if error
                .as_database_error()
                .and_then(|database_error| database_error.constraint())
                == Some("roles_name_key") =>
        {
            Err(Error::Conflict(FieldError {
                field: "name",
                code: "conflict",
                message: "role name is already used".to_owned(),
            }))
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn update(
    db: impl PgExecutor<'_>,
    id: Uuid,
    display_name: &str,
    description: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE roles SET display_name = $2, description = $3, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(display_name)
    .bind(description)
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub(crate) async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, Error> {
    match sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
    {
        Ok(result) => Ok(result.rows_affected() == 1),
        Err(error)
            if error
                .as_database_error()
                .and_then(|database_error| database_error.constraint())
                == Some("users_role_id_fkey") =>
        {
            Err(Error::Conflict(FieldError {
                field: "role_id",
                code: "conflict",
                message: "role is assigned to one or more users".to_owned(),
            }))
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn replace_permissions(
    db: &mut PgConnection,
    role_id: Uuid,
    ids: &[Uuid],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut *db)
        .await?;
    for id in ids {
        sqlx::query("INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)")
            .bind(role_id)
            .bind(id)
            .execute(&mut *db)
            .await?;
    }
    Ok(())
}
