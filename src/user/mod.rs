mod handler;
pub(crate) mod store;

use std::collections::BTreeSet;

use uuid::Uuid;

pub(crate) struct Identity {
    pub user_id: Uuid,
    pub name: String,
    pub email: String,
    pub auth_version: i64,
    pub role_id: Uuid,
    pub role: String,
    pub permissions: BTreeSet<String>,
}

impl Identity {
    pub(crate) fn has(&self, resource: &str, action: &str) -> bool {
        crate::role::rule::has(self.role_id, &self.permissions, resource, action)
    }
}

pub(crate) use handler::routes;

pub(crate) struct Credentials {
    pub user_id: Uuid,
    pub name: String,
    pub email: String,
    pub password_hash: String,
    pub auth_version: i64,
}

pub(crate) struct NewUser {
    pub name: String,
    pub email: String,
    pub password_hash: String,
    pub role_id: Uuid,
}
