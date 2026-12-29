use std::error::Error as StdError;
use std::iter::successors;
use std::time::Duration;

use axum::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::field::FieldError;
use crate::http::response::{ErrorDetail, failure, request_id};

pub(crate) type BoxError = Box<dyn StdError + Send + Sync + 'static>;

pub(crate) enum Error {
    Invalid(Vec<FieldError>),
    InvalidBody(&'static str),
    Unauthorized,
    InvalidCredentials,
    Forbidden(&'static str),
    NotFound(&'static str),
    Conflict(FieldError),
    PayloadTooLarge,
    UnsupportedMediaType,
    TooManyRequests { retry_after: Duration },
    Unavailable(BoxError),
    Internal(BoxError),
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            Self::Invalid(errors) => failure(
                StatusCode::BAD_REQUEST,
                "Invalid request",
                errors.into_iter().map(ErrorDetail::from).collect(),
            ),
            Self::InvalidBody(detail) => plain(
                StatusCode::BAD_REQUEST,
                "Invalid request",
                "bad_request",
                detail,
            ),
            Self::Unauthorized => {
                let mut response = plain(
                    StatusCode::UNAUTHORIZED,
                    "Authentication required",
                    "unauthorized",
                    "Authentication required",
                );
                response
                    .headers_mut()
                    .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                response
            }
            Self::InvalidCredentials => {
                let mut response = plain(
                    StatusCode::UNAUTHORIZED,
                    "Invalid email or password",
                    "invalid_credentials",
                    "Invalid email or password",
                );
                response
                    .headers_mut()
                    .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                response
            }
            Self::Forbidden(detail) => {
                plain(StatusCode::FORBIDDEN, "Access denied", "forbidden", detail)
            }
            Self::NotFound(detail) => plain(
                StatusCode::NOT_FOUND,
                "Resource not found",
                "not_found",
                detail,
            ),
            Self::Conflict(error) => failure(
                StatusCode::CONFLICT,
                "The request conflicts with the current state of the resource",
                vec![error.into()],
            ),
            Self::PayloadTooLarge => plain(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body too large",
                "payload_too_large",
                "The request body exceeds the size limit",
            ),
            Self::UnsupportedMediaType => plain(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Unsupported media type",
                "unsupported_media_type",
                "Content-Type must be application/json",
            ),
            Self::TooManyRequests { retry_after } => {
                let mut response = plain(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many requests",
                    "too_many_requests",
                    "Too many requests",
                );
                let seconds = retry_after
                    .as_secs()
                    .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
                    .max(1);
                if let Ok(value) = HeaderValue::try_from(seconds.to_string()) {
                    response.headers_mut().insert(RETRY_AFTER, value);
                }
                response
            }
            Self::Unavailable(error) => {
                log_cause(&error);
                plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The service is unavailable",
                    "service_unavailable",
                    "The service is unavailable",
                )
            }
            Self::Internal(error) => {
                let id = request_id();
                tracing::error!(log_id = %id, error = chain(&*error), "request failed");
                plain(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong",
                    "internal_server_error",
                    &format!("Contact support with log_id {id}"),
                )
            }
        }
    }
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Internal(Box::new(error))
    }
}

impl From<redis::RedisError> for Error {
    fn from(error: redis::RedisError) -> Self {
        Self::Unavailable(Box::new(error))
    }
}

fn plain(status: StatusCode, message: &'static str, code: &'static str, detail: &str) -> Response {
    let detail = ErrorDetail {
        field: None,
        code,
        message: detail.to_owned(),
    };
    failure(status, message, vec![detail])
}

fn log_cause(error: &BoxError) {
    let id = request_id();
    tracing::error!(log_id = %id, error = chain(&**error), "request failed");
}

pub(crate) fn error_chain(error: &Error) -> String {
    match error {
        Error::Unavailable(source) | Error::Internal(source) => chain(&**source),
        _ => "error has no source".to_owned(),
    }
}

pub(crate) fn chain(error: &(dyn StdError + 'static)) -> String {
    successors(Some(error), |&error| error.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::*;
    use crate::field::FieldError;
    use crate::http::testing::{ID, request, send};
    use axum::Router;
    use axum::http::Method;
    use axum::routing::get;
    use serde_json::json;
    use std::time::Duration;

    fn app(handler: fn() -> Error) -> Router {
        Router::new()
            .route("/", get(move || async move { handler() }))
            .layer(crate::Kit::for_test(None).layer())
    }

    fn unauthorized() -> Error {
        Error::Unauthorized
    }

    fn invalid_credentials() -> Error {
        Error::InvalidCredentials
    }

    fn forbidden() -> Error {
        Error::Forbidden("The account lacks this permission")
    }

    fn not_found() -> Error {
        Error::NotFound("The role does not exist")
    }

    fn rate_limited() -> Error {
        Error::TooManyRequests {
            retry_after: Duration::from_millis(1200),
        }
    }

    fn rate_limited_now() -> Error {
        Error::TooManyRequests {
            retry_after: Duration::ZERO,
        }
    }

    fn unavailable() -> Error {
        redis::RedisError::from(std::io::Error::other("cache-secret")).into()
    }

    fn internal() -> Error {
        Error::Internal(Box::new(std::io::Error::other("database-secret")))
    }

    fn database_failure() -> Error {
        sqlx::Error::RowNotFound.into()
    }

    #[tokio::test]
    async fn unauthorized_requires_bearer_and_uses_full_envelope() {
        let reply = send(&app(unauthorized), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(reply.status.as_u16(), 401);
        assert_eq!(reply.headers["www-authenticate"], "Bearer");
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 401,
                "status": false,
                "message": "Authentication required",
                "error": [{"code": "unauthorized", "message": "Authentication required"}]
            })
        );
    }

    #[tokio::test]
    async fn invalid_credentials_use_the_same_bearer_challenge_envelope() {
        let reply = send(
            &app(invalid_credentials),
            request(Method::GET, "/", Some(ID), ""),
        )
        .await;
        assert_eq!(reply.status.as_u16(), 401);
        assert_eq!(reply.headers["www-authenticate"], "Bearer");
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 401,
                "status": false,
                "message": "Invalid email or password",
                "error": [{
                    "code": "invalid_credentials",
                    "message": "Invalid email or password"
                }]
            })
        );
    }

    #[tokio::test]
    async fn forbidden_uses_the_supplied_detail() {
        let reply = send(&app(forbidden), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 403,
                "status": false,
                "message": "Access denied",
                "error": [{"code": "forbidden", "message": "The account lacks this permission"}]
            })
        );
    }

    #[tokio::test]
    async fn not_found_uses_the_starter_kit_response() {
        let reply = send(&app(not_found), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 404,
                "status": false,
                "message": "Resource not found",
                "error": [{"code": "not_found", "message": "The role does not exist"}]
            })
        );
    }

    #[tokio::test]
    async fn retry_after_rounds_up_and_uses_full_envelope() {
        let reply = send(&app(rate_limited), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(reply.headers["retry-after"], "2");
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 429,
                "status": false,
                "message": "Too many requests",
                "error": [{"code": "too_many_requests", "message": "Too many requests"}]
            })
        );
    }

    #[tokio::test]
    async fn retry_after_never_returns_zero() {
        let reply = send(
            &app(rate_limited_now),
            request(Method::GET, "/", Some(ID), ""),
        )
        .await;
        assert_eq!(reply.headers["retry-after"], "1");
    }

    #[tokio::test]
    async fn unavailable_hides_the_cause() {
        let reply = send(&app(unavailable), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 503,
                "status": false,
                "message": "The service is unavailable",
                "error": [{"code": "service_unavailable", "message": "The service is unavailable"}]
            })
        );
        assert!(!reply.body.to_string().contains("cache-secret"));
    }

    #[tokio::test]
    async fn internal_hides_the_cause_and_points_to_the_log_id() {
        let reply = send(&app(internal), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 500,
                "status": false,
                "message": "Something went wrong",
                "error": [{"code": "internal_server_error", "message": format!("Contact support with log_id {ID}")}]
            })
        );
        assert!(!reply.body.to_string().contains("database-secret"));
    }

    #[tokio::test]
    async fn sqlx_errors_become_internal_errors() {
        let reply = send(
            &app(database_failure),
            request(Method::GET, "/", Some(ID), ""),
        )
        .await;
        assert_eq!(reply.body["code"], 500);
        assert_eq!(reply.body["error"][0]["code"], "internal_server_error");
    }

    #[tokio::test]
    async fn invalid_and_conflict_errors_keep_field_details() {
        let invalid = || {
            Error::Invalid(vec![FieldError {
                field: "email",
                code: "invalid_format",
                message: "email must be a valid email address".to_owned(),
            }])
        };
        let reply = send(&app(invalid), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 400,
                "status": false,
                "message": "Invalid request",
                "error": [{"field": "email", "code": "invalid_format", "message": "email must be a valid email address"}]
            })
        );

        let conflict = || {
            Error::Conflict(FieldError {
                field: "name",
                code: "conflict",
                message: "name already exists".to_owned(),
            })
        };
        let reply = send(&app(conflict), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 409,
                "status": false,
                "message": "The request conflicts with the current state of the resource",
                "error": [{"field": "name", "code": "conflict", "message": "name already exists"}]
            })
        );
    }
}
