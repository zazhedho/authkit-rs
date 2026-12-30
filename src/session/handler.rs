use std::{cmp::Reverse, sync::Arc};

use axum::{
    Extension, Router,
    http::StatusCode,
    response::Response,
    routing::{delete, get},
};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{
    auth::scope::Scope,
    http::{
        error::Error,
        extract::Path,
        guard::{Authenticator, signed_in},
        response::{success, success_empty},
    },
};

#[derive(Serialize)]
struct SessionReply {
    id: Uuid,
    ip: String,
    user_agent: String,
    login_at: String,
    last_activity: String,
    current: bool,
}

pub(crate) fn routes() -> Router {
    Router::new()
        .route("/auth/sessions", get(list).delete(delete_others))
        .route("/auth/sessions/{id}", delete(delete_one))
        .route_layer(signed_in())
}

async fn list(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
) -> Result<Response, Error> {
    let mut sessions = auth.sessions.list(scope.user_id).await?;
    sessions.retain(|session| session.ver == scope.auth_version);
    sessions.sort_by_key(|session| Reverse(session.last_activity));
    let data = sessions
        .into_iter()
        .map(|session| {
            Ok(SessionReply {
                id: session.id,
                ip: session.ip.to_string(),
                user_agent: session.user_agent,
                login_at: format_timestamp(session.login_at)?,
                last_activity: format_timestamp(session.last_activity)?,
                current: session.id == scope.session_id,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(success(StatusCode::OK, data))
}

async fn delete_one(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
    Path(session_id): Path<Uuid>,
) -> Result<Response, Error> {
    if !auth.sessions.delete(scope.user_id, session_id).await? {
        return Err(Error::NotFound("The session does not exist"));
    }
    Ok(success_empty())
}

async fn delete_others(
    Extension(auth): Extension<Arc<Authenticator>>,
    scope: Scope,
) -> Result<Response, Error> {
    auth.sessions
        .delete_all(scope.user_id, Some(scope.session_id))
        .await?;
    Ok(success_empty())
}

fn format_timestamp(milliseconds: i64) -> Result<String, Error> {
    let timestamp = OffsetDateTime::from_unix_timestamp_nanos(i128::from(milliseconds) * 1_000_000)
        .map_err(|_| internal("session timestamp is out of range"))?;
    timestamp
        .format(&Rfc3339)
        .map_err(|_| internal("session timestamp formatting failed"))
}

fn internal(message: &'static str) -> Error {
    Error::Internal(Box::new(std::io::Error::other(message)))
}
