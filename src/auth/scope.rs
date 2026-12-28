use std::{collections::BTreeSet, io, sync::Arc};

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

use crate::http::error::Error;
use crate::http::extract::{request_log_id, with_request_log_id};
use crate::http::guard::Authenticator;
use crate::role::SUPERADMIN;
#[cfg(feature = "testing")]
use crate::role::USER;
use crate::user::Identity;

#[derive(Clone)]
pub struct Scope {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub name: String,
    pub email: String,
    pub role: String,
    role_id: Uuid,
    permissions: BTreeSet<String>,
}

impl Scope {
    pub fn has(&self, resource: &str, action: &str) -> bool {
        self.role_id == SUPERADMIN || self.permissions.contains(&format!("{resource}:{action}"))
    }

    pub(crate) fn from_identity(identity: Identity, session_id: Uuid) -> Self {
        Self {
            user_id: identity.user_id,
            session_id,
            name: identity.name,
            email: identity.email,
            role: identity.role,
            role_id: identity.role_id,
            permissions: identity.permissions,
        }
    }

    #[cfg(feature = "testing")]
    pub fn for_test(permissions: &[(&str, &str)]) -> Self {
        Self {
            user_id: Uuid::from_u128(1),
            session_id: Uuid::from_u128(2),
            name: "Test User".to_owned(),
            email: "test@example.test".to_owned(),
            role: "user".to_owned(),
            role_id: USER,
            permissions: permissions
                .iter()
                .map(|(resource, action)| format!("{resource}:{action}"))
                .collect(),
        }
    }
}

pub(crate) async fn from_parts(parts: &mut Parts) -> Result<Scope, Error> {
    let authenticator = parts
        .extensions
        .get::<Arc<Authenticator>>()
        .cloned()
        .ok_or_else(|| internal("auth layer is missing"))?;
    if let Some(scope) = parts.extensions.get::<Scope>() {
        return Ok(scope.clone());
    }

    let scope = authenticator.authenticate(&parts.headers).await?;
    parts.extensions.insert(scope.clone());
    Ok(scope)
}

fn internal(message: &'static str) -> Error {
    Error::Internal(Box::new(io::Error::other(message)))
}

impl<S> FromRequestParts<S> for Scope
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let id = request_log_id(&parts.headers);
        with_request_log_id(id, async {
            from_parts(parts).await.map_err(IntoResponse::into_response)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use uuid::Uuid;

    use super::Scope;
    use crate::{
        role::{SUPERADMIN, USER},
        user::Identity,
    };

    fn identity(role_id: Uuid, role: &str) -> Identity {
        Identity {
            user_id: Uuid::from_u128(1),
            name: "Test User".to_owned(),
            email: "test@example.test".to_owned(),
            auth_version: 0,
            role_id,
            role: role.to_owned(),
            permissions: BTreeSet::new(),
        }
    }

    #[test]
    fn only_the_superadmin_role_id_bypasses_permission_checks() {
        let ordinary = Scope::from_identity(identity(USER, "superadmin"), Uuid::from_u128(2));
        let superadmin = Scope::from_identity(identity(SUPERADMIN, "user"), Uuid::from_u128(3));

        assert!(!ordinary.has("orders", "view"));
        assert!(superadmin.has("orders", "view"));
    }
}
