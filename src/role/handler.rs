use std::collections::BTreeSet;
use std::sync::Arc;

use axum::{
    Extension, Router,
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::scope::Scope,
    field::{FieldError, normalize_display_name},
    http::{
        error::Error,
        extract::{Json, Path},
        guard::{Authenticator, can, from_parts},
        handler::{forbidden, format_timestamp, internal, require},
        response::{request_id, success, success_empty},
    },
    role::{SUPERADMIN, rule, store},
    user::Identity,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    name: String,
    display_name: String,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateInput {
    display_name: String,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionsInput {
    permission_ids: Vec<Uuid>,
}

#[derive(Serialize)]
struct RoleReply {
    id: Uuid,
    name: String,
    display_name: String,
    description: Option<String>,
    is_system: bool,
    created_at: String,
    updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<Vec<PermissionReply>>,
}

#[derive(Serialize)]
struct PermissionReply {
    id: Uuid,
    resource: String,
    action: String,
    description: Option<String>,
}

pub(crate) fn routes() -> Router {
    Router::new()
        .route(
            "/roles",
            get(list)
                .route_layer(can("roles", "view"))
                .merge(post(create).route_layer(can("roles", "create"))),
        )
        .route(
            "/roles/{id}",
            get(get_role)
                .route_layer(can("roles", "view"))
                .route_layer(middleware::from_fn(hide_superadmin))
                .merge(
                    put(update)
                        .route_layer(can("roles", "update"))
                        .route_layer(middleware::from_fn(hide_superadmin)),
                )
                .merge(
                    delete(remove)
                        .route_layer(can("roles", "delete"))
                        .route_layer(middleware::from_fn(hide_superadmin)),
                ),
        )
        .route(
            "/roles/{id}/permissions",
            put(replace_permissions)
                .route_layer(can("roles", "update"))
                .route_layer(middleware::from_fn(hide_superadmin)),
        )
        .route(
            "/permissions",
            get(list_permissions).route_layer(can("roles", "view")),
        )
}

async fn hide_superadmin(request: Request, next: Next) -> Response {
    let role_id = request
        .uri()
        .path()
        .split('/')
        .find_map(|segment| Uuid::parse_str(segment).ok());
    let (mut parts, body) = request.into_parts();
    let scope = match from_parts(&mut parts).await {
        Ok(scope) => scope,
        Err(error) => return error.into_response(),
    };
    if role_id == Some(SUPERADMIN) && scope.role_id() != SUPERADMIN {
        return Error::NotFound("The role does not exist").into_response();
    }
    next.run(Request::from_parts(parts, body)).await
}

async fn create(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Json(input): Json<CreateInput>,
) -> Result<Response, Error> {
    if !valid_role_name(&input.name) {
        return Err(Error::Invalid(vec![FieldError::invalid_format(
            "name",
            "must match [a-z][a-z0-9_-]{1,49}",
        )]));
    }
    let display_name =
        normalize_display_name(&input.display_name).map_err(|error| Error::Invalid(vec![error]))?;
    let description = normalize_description(input.description)?;

    let (mut transaction, actor) = rule::begin(&auth.pool, &scope).await?;
    require(&actor, "roles", "create")?;
    let role_id = store::insert(
        &mut *transaction,
        &input.name,
        &display_name,
        description.as_deref(),
    )
    .await?;
    let role = store::get(&mut *transaction, role_id)
        .await?
        .ok_or_else(|| internal("created role could not be read"))?;
    transaction.commit().await?;
    tracing::info!(log_id = %request_id(), actor_id = %actor.user_id, role_id = %role_id, "role created");
    Ok(success(StatusCode::CREATED, reply(role, false)?))
}

async fn list(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
) -> Result<Response, Error> {
    let roles = store::list(&auth.pool)
        .await?
        .into_iter()
        .filter(|role| rule::visible(scope.role_id(), role.id))
        .map(|role| reply(role, false))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(success(StatusCode::OK, roles))
}

async fn get_role(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(role_id): Path<Uuid>,
) -> Result<Response, Error> {
    let role = store::get(&auth.pool, role_id)
        .await?
        .ok_or(Error::NotFound("The role does not exist"))?;
    ensure_visible(scope.role_id(), &role)?;
    Ok(success(StatusCode::OK, reply(role, true)?))
}

async fn update(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(role_id): Path<Uuid>,
    Json(input): Json<UpdateInput>,
) -> Result<Response, Error> {
    let display_name =
        normalize_display_name(&input.display_name).map_err(|error| Error::Invalid(vec![error]))?;
    let description = normalize_description(input.description)?;

    let (mut transaction, actor) = rule::begin(&auth.pool, &scope).await?;
    require(&actor, "roles", "update")?;
    let role = store::get(&mut *transaction, role_id)
        .await?
        .ok_or(Error::NotFound("The role does not exist"))?;
    ensure_manageable(&actor, &role)?;
    if !store::update(
        &mut *transaction,
        role_id,
        &display_name,
        description.as_deref(),
    )
    .await?
    {
        return Err(Error::NotFound("The role does not exist"));
    }
    let updated = store::get(&mut *transaction, role_id)
        .await?
        .ok_or_else(|| internal("updated role could not be read"))?;
    transaction.commit().await?;
    tracing::info!(log_id = %request_id(), actor_id = %actor.user_id, role_id = %role_id, "role updated");
    Ok(success(StatusCode::OK, reply(updated, false)?))
}

async fn remove(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(role_id): Path<Uuid>,
) -> Result<Response, Error> {
    let (mut transaction, actor) = rule::begin(&auth.pool, &scope).await?;
    require(&actor, "roles", "delete")?;
    let role = store::get(&mut *transaction, role_id)
        .await?
        .ok_or(Error::NotFound("The role does not exist"))?;
    ensure_manageable(&actor, &role)?;
    if role.is_system {
        return Err(forbidden());
    }
    if !store::delete(&mut *transaction, role_id).await? {
        return Err(Error::NotFound("The role does not exist"));
    }
    transaction.commit().await?;
    tracing::info!(log_id = %request_id(), actor_id = %actor.user_id, role_id = %role_id, "role deleted");
    Ok(success_empty())
}

async fn replace_permissions(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(role_id): Path<Uuid>,
    Json(input): Json<PermissionsInput>,
) -> Result<Response, Error> {
    let ids = input
        .permission_ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let (mut transaction, actor) = rule::begin(&auth.pool, &scope).await?;
    require(&actor, "roles", "update")?;
    let role = store::get(&mut *transaction, role_id)
        .await?
        .ok_or(Error::NotFound("The role does not exist"))?;
    ensure_manageable(&actor, &role)?;
    if role_id == SUPERADMIN {
        return Err(forbidden());
    }

    let permissions = store::permissions_by_ids(&mut *transaction, ids.clone()).await?;
    if permissions.len() != ids.len() {
        return Err(Error::Invalid(vec![FieldError::invalid_format(
            "permission_ids",
            "must refer to known permissions",
        )]));
    }
    let permission_names = permission_names(&permissions);
    if !rule::covers(&actor, role_id, &permission_names) {
        return Err(forbidden());
    }
    store::replace_permissions(&mut transaction, role_id, &ids).await?;
    let updated = store::get(&mut *transaction, role_id)
        .await?
        .ok_or_else(|| internal("updated role could not be read"))?;
    transaction.commit().await?;
    tracing::info!(log_id = %request_id(), actor_id = %actor.user_id, role_id = %role_id, "role permissions replaced");
    Ok(success(StatusCode::OK, reply(updated, true)?))
}

async fn list_permissions(
    Extension(auth): Extension<Arc<Authenticator>>,
    _: Scope,
) -> Result<Response, Error> {
    let permissions = store::permissions(&auth.pool)
        .await?
        .into_iter()
        .map(permission_reply)
        .collect::<Vec<_>>();
    Ok(success(StatusCode::OK, permissions))
}

fn ensure_visible(actor_role_id: Uuid, role: &store::Role) -> Result<(), Error> {
    if rule::visible(actor_role_id, role.id) {
        Ok(())
    } else {
        Err(Error::NotFound("The role does not exist"))
    }
}

fn ensure_manageable(actor: &Identity, role: &store::Role) -> Result<(), Error> {
    ensure_visible(actor.role_id, role)?;
    if role.is_system && actor.role_id != SUPERADMIN {
        return Err(forbidden());
    }
    if rule::covers(actor, role.id, &permission_names(&role.permissions)) {
        Ok(())
    } else {
        Err(forbidden())
    }
}

fn permission_names(permissions: &[store::Permission]) -> BTreeSet<String> {
    permissions
        .iter()
        .map(|permission| format!("{}:{}", permission.resource, permission.action))
        .collect()
}

fn permission_reply(permission: store::Permission) -> PermissionReply {
    PermissionReply {
        id: permission.id,
        resource: permission.resource,
        action: permission.action,
        description: permission.description,
    }
}

fn reply(role: store::Role, include_permissions: bool) -> Result<RoleReply, Error> {
    let store::Role {
        id,
        name,
        display_name,
        description,
        is_system,
        created_at,
        updated_at,
        permissions,
    } = role;
    Ok(RoleReply {
        id,
        name,
        display_name,
        description,
        is_system,
        created_at: format_timestamp(created_at)?,
        updated_at: format_timestamp(updated_at)?,
        permissions: include_permissions
            .then(|| permissions.into_iter().map(permission_reply).collect()),
    })
}

fn valid_role_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (2..=50).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
        })
}

fn normalize_description(description: Option<String>) -> Result<Option<String>, Error> {
    let Some(description) = description else {
        return Ok(None);
    };
    let description = description.trim();
    if description.chars().count() > 500 {
        return Err(Error::Invalid(vec![FieldError::too_long(
            "description",
            500,
        )]));
    }
    Ok((!description.is_empty()).then(|| description.to_owned()))
}
