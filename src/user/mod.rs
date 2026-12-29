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
