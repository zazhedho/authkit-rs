use std::sync::Arc;

use axum::{
    Extension, Router,
    extract::Query,
    http::StatusCode,
    response::Response,
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{
    auth::scope::Scope,
    field::{FieldError, normalize_email, normalize_name},
    http::{
        error::{Error, error_chain},
        extract::{Json, Path},
        guard::{Authenticator, can},
        response::{paginated, request_id, success, success_empty},
    },
    page::{Page, PageRequest},
    password::policy::check,
    role::{SUPERADMIN, rule},
    user::{Identity, NewUser, store},
};

const FORBIDDEN_MESSAGE: &str = "The account lacks this permission";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    name: String,
    email: String,
    password: String,
    role_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateInput {
    name: String,
    role_id: Uuid,
}

#[derive(Deserialize)]
struct ListParams {
    page: Option<i64>,
    limit: Option<i64>,
    search: Option<String>,
}

#[derive(Serialize)]
struct RoleReply {
    id: Uuid,
    name: String,
    display_name: String,
}

#[derive(Serialize)]
struct UserReply {
    id: Uuid,
    name: String,
    email: String,
    role: RoleReply,
    created_at: String,
    updated_at: String,
}

pub(crate) fn routes() -> Router {
    Router::new()
        .route(
            "/users",
            get(list)
                .layer(can("users", "list"))
                .merge(post(create).layer(can("users", "create"))),
        )
        .route(
            "/users/{id}",
            get(get_user)
                .layer(can("users", "view"))
                .merge(put(update).layer(can("users", "update")))
                .merge(delete(delete_user).layer(can("users", "delete"))),
        )
}

async fn create(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Json(input): Json<CreateInput>,
) -> Result<Response, Error> {
    let name = normalize_name(&input.name).map_err(|error| Error::Invalid(vec![error]))?;
    let email = normalize_email(&input.email).map_err(|error| Error::Invalid(vec![error]))?;
    check("password", &input.password, &name, &email)
        .map_err(|error| Error::Invalid(vec![error]))?;
    let password_hash = auth.hasher.hash(input.password).await?;

    let (mut transaction, actor) = rule::begin(&auth.pool, &scope).await?;
    require_identity(&actor, "create")?;
    let role = store::role(&mut *transaction, input.role_id)
        .await?
        .filter(|role| role.id != SUPERADMIN || actor.role_id == SUPERADMIN)
        .ok_or_else(invalid_role)?;
    if !rule::covers(&actor, role.id, &role.permissions) {
        return Err(forbidden());
    }
    let user_id = store::insert(
        &mut *transaction,
        &NewUser {
            name,
            email,
            password_hash,
            role_id: role.id,
        },
    )
    .await?;
    let user = store::get(&mut *transaction, user_id)
        .await?
        .ok_or_else(|| internal("created user could not be read"))?;
    transaction.commit().await?;
    tracing::info!(log_id = %request_id(), actor_id = %actor.user_id, target_id = %user_id, "user created");
    Ok(success(StatusCode::CREATED, reply(user)?))
}

async fn list(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Query(params): Query<ListParams>,
) -> Result<Response, Error> {
    let request = PageRequest::new(
        params.page.unwrap_or(1),
        params.limit.unwrap_or(PageRequest::DEFAULT_LIMIT),
    )
    .map_err(Error::Invalid)?;
    let search = params
        .search
        .map(|search| search.trim().to_owned())
        .filter(|search| !search.is_empty());
    if search
        .as_ref()
        .is_some_and(|search| search.chars().count() > 200)
    {
        return Err(Error::Invalid(vec![FieldError::too_long("search", 200)]));
    }

    let page = store::list(
        &auth.pool,
        request,
        search.as_deref(),
        scope.role_id() == SUPERADMIN,
    )
    .await?;
    let Page {
        items,
        total,
        request,
    } = page;
    let items = items
        .into_iter()
        .map(reply)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(paginated(
        Page {
            items,
            total,
            request,
        },
        |user| user,
    ))
}

async fn get_user(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(user_id): Path<Uuid>,
) -> Result<Response, Error> {
    let user = store::get(&auth.pool, user_id)
        .await?
        .ok_or(Error::NotFound("The user does not exist"))?;
    ensure_visible(scope.role_id(), &user)?;
    Ok(success(StatusCode::OK, reply(user)?))
}

async fn update(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(user_id): Path<Uuid>,
    Json(input): Json<UpdateInput>,
) -> Result<Response, Error> {
    let name = normalize_name(&input.name).map_err(|error| Error::Invalid(vec![error]))?;
    let (mut transaction, actor) = rule::begin(&auth.pool, &scope).await?;
    require_identity(&actor, "update")?;
    let user = store::get(&mut *transaction, user_id)
        .await?
        .ok_or(Error::NotFound("The user does not exist"))?;
    ensure_manageable(&actor, &user)?;
    // The shared lock and self-change checks leave one live superadmin.
    if user_id == actor.user_id && input.role_id != user.role.id {
        return Err(forbidden());
    }
    let role = store::role(&mut *transaction, input.role_id)
        .await?
        .filter(|role| role.id != SUPERADMIN || actor.role_id == SUPERADMIN)
        .ok_or_else(invalid_role)?;
    if !rule::covers(&actor, role.id, &role.permissions) {
        return Err(forbidden());
    }
    if !store::update(&mut *transaction, user_id, &name, role.id).await? {
        return Err(Error::NotFound("The user does not exist"));
    }
    let user = store::get(&mut *transaction, user_id)
        .await?
        .ok_or_else(|| internal("updated user could not be read"))?;
    transaction.commit().await?;
    tracing::info!(log_id = %request_id(), actor_id = %actor.user_id, target_id = %user_id, "user updated");
    Ok(success(StatusCode::OK, reply(user)?))
}

async fn delete_user(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(user_id): Path<Uuid>,
) -> Result<Response, Error> {
    let (mut transaction, actor) = rule::begin(&auth.pool, &scope).await?;
    require_identity(&actor, "delete")?;
    let user = store::get(&mut *transaction, user_id)
        .await?
        .ok_or(Error::NotFound("The user does not exist"))?;
    ensure_manageable(&actor, &user)?;
    if user_id == actor.user_id {
        return Err(forbidden());
    }
    if !store::soft_delete(&mut *transaction, user_id).await? {
        return Err(Error::NotFound("The user does not exist"));
    }
    transaction.commit().await?;
    tracing::info!(log_id = %request_id(), actor_id = %actor.user_id, target_id = %user_id, "user deleted");
    if let Err(error) = auth.sessions.delete_all(user_id, None).await {
        tracing::warn!(
            log_id = %request_id(),
            actor_id = %actor.user_id,
            target_id = %user_id,
            error = %error_chain(&error),
            "deleted user session revocation failed"
        );
    }
    Ok(success_empty())
}

fn require_identity(actor: &Identity, action: &str) -> Result<(), Error> {
    if actor.has("users", action) {
        Ok(())
    } else {
        Err(forbidden())
    }
}

fn ensure_visible(actor_role_id: Uuid, user: &store::User) -> Result<(), Error> {
    if user.role.id == SUPERADMIN && actor_role_id != SUPERADMIN {
        return Err(Error::NotFound("The user does not exist"));
    }
    Ok(())
}

fn ensure_manageable(actor: &Identity, user: &store::User) -> Result<(), Error> {
    ensure_visible(actor.role_id, user)?;
    if rule::covers(actor, user.role.id, &user.role.permissions) {
        Ok(())
    } else {
        Err(forbidden())
    }
}

fn reply(user: store::User) -> Result<UserReply, Error> {
    Ok(UserReply {
        id: user.id,
        name: user.name,
        email: user.email,
        role: RoleReply {
            id: user.role.id,
            name: user.role.name,
            display_name: user.role.display_name,
        },
        created_at: format_timestamp(user.created_at)?,
        updated_at: format_timestamp(user.updated_at)?,
    })
}

fn format_timestamp(timestamp: OffsetDateTime) -> Result<String, Error> {
    timestamp
        .format(&Rfc3339)
        .map_err(|_| internal("user timestamp formatting failed"))
}

fn invalid_role() -> Error {
    Error::Invalid(vec![FieldError::invalid_format(
        "role_id",
        "must refer to an available role",
    )])
}

fn forbidden() -> Error {
    Error::Forbidden(FORBIDDEN_MESSAGE)
}

fn internal(message: &'static str) -> Error {
    Error::Internal(Box::new(std::io::Error::other(message)))
}
