use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{http::error::Error, user::Identity};

const FORBIDDEN_MESSAGE: &str = "The account lacks this permission";

pub(crate) fn require(actor: &Identity, resource: &str, action: &str) -> Result<(), Error> {
    if actor.has(resource, action) {
        Ok(())
    } else {
        Err(forbidden())
    }
}

pub(crate) fn forbidden() -> Error {
    Error::Forbidden(FORBIDDEN_MESSAGE)
}

pub(crate) fn internal(message: &'static str) -> Error {
    Error::Internal(Box::new(std::io::Error::other(message)))
}

pub(crate) fn format_timestamp(timestamp: OffsetDateTime) -> Result<String, Error> {
    timestamp
        .format(&Rfc3339)
        .map_err(|_| internal("timestamp formatting failed"))
}
