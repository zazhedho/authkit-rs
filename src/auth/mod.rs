mod handler;
mod register;
pub(crate) mod scope;
pub(crate) mod token;

use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct TokenReply {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) expires_in: u64,
}

pub(crate) use handler::{LimitGroup, auth_limit, routes, start_session};
