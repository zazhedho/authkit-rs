use std::future::Future;

use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts};
use axum::http::header::HeaderName;
use axum::http::{HeaderMap, StatusCode};
use uuid::Uuid;

use crate::http::error::Error;
use crate::http::response::REQUEST_ID;

const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

#[derive(FromRequest)]
#[from_request(via(axum::Json), rejection(Error))]
pub(crate) struct Json<T>(pub(crate) T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(Error))]
#[cfg(test)]
pub(crate) struct Query<T>(pub(crate) T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(Error))]
pub(crate) struct Path<T>(pub(crate) T);

pub(crate) fn request_log_id(headers: &HeaderMap) -> Uuid {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value).ok())
        .unwrap_or_else(Uuid::new_v4)
}

pub(crate) async fn with_request_log_id<F>(id: Uuid, future: F) -> F::Output
where
    F: Future,
{
    if REQUEST_ID.try_with(|_| ()).is_ok() {
        future.await
    } else {
        REQUEST_ID.scope(id, future).await
    }
}

impl From<JsonRejection> for Error {
    fn from(rejection: JsonRejection) -> Self {
        match rejection.status() {
            StatusCode::PAYLOAD_TOO_LARGE => Self::PayloadTooLarge,
            StatusCode::UNSUPPORTED_MEDIA_TYPE => Self::UnsupportedMediaType,
            _ => Self::InvalidBody("The request body is not valid JSON for this route"),
        }
    }
}

impl From<QueryRejection> for Error {
    fn from(_: QueryRejection) -> Self {
        Self::InvalidBody("The query string is invalid")
    }
}

impl From<PathRejection> for Error {
    fn from(_: PathRejection) -> Self {
        Self::InvalidBody("The path is invalid")
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::*;
    use crate::http::response::REQUEST_ID;
    use crate::http::testing::{ID, request, send};
    use axum::extract::DefaultBodyLimit;
    use axum::http::Method;
    use axum::routing::get;
    use axum::{Json as AxumJson, Router};
    use serde::Deserialize;
    use serde_json::json;
    use uuid::Uuid;

    #[derive(Deserialize)]
    struct Input {
        count: i64,
    }

    async fn json_route(Json(input): Json<Input>) -> AxumJson<i64> {
        AxumJson(input.count)
    }

    async fn query_route(Query(_): Query<Input>) -> &'static str {
        "ok"
    }

    async fn path_route(Path(_): Path<Uuid>) -> &'static str {
        "ok"
    }

    async fn id_route() -> AxumJson<Uuid> {
        AxumJson(crate::http::response::request_id())
    }

    fn app() -> Router {
        Router::new()
            .route("/", get(id_route).post(json_route))
            .route("/query", get(query_route))
            .route("/path/{id}", get(path_route))
            .layer(crate::Kit::for_test(None).layer())
    }

    #[tokio::test]
    async fn valid_request_id_reaches_extractor_and_response() {
        let reply = send(&app(), request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(reply.body, json!(ID));
        assert!(!reply.headers.contains_key("x-request-id"));
    }

    #[tokio::test]
    async fn invalid_request_id_is_replaced_once() {
        let reply = send(&app(), request(Method::GET, "/", Some("not-a-uuid"), "")).await;
        assert!(
            reply
                .body
                .as_str()
                .is_some_and(|id| Uuid::parse_str(id).is_ok())
        );
        assert!(!reply.headers.contains_key("x-request-id"));
    }

    #[tokio::test]
    async fn nested_request_log_id_uses_the_active_id() {
        let active = Uuid::new_v4();
        let replacement = Uuid::new_v4();
        let actual = REQUEST_ID
            .scope(active, async {
                super::with_request_log_id(replacement, async {
                    crate::http::response::request_id()
                })
                .await
            })
            .await;

        assert_eq!(actual, active);
    }

    #[tokio::test]
    async fn bad_json_query_and_path_use_the_error_envelope() {
        let app = app();
        for (request, detail) in [
            (
                request(Method::POST, "/", Some(ID), "{"),
                "The request body is not valid JSON for this route",
            ),
            (
                request(Method::GET, "/query?count=x", Some(ID), ""),
                "The query string is invalid",
            ),
            (
                request(Method::GET, "/path/not-a-uuid", Some(ID), ""),
                "The path is invalid",
            ),
        ] {
            let reply = send(&app, request).await;
            assert_eq!(
                reply.body,
                json!({
                    "log_id": ID,
                    "code": 400,
                    "status": false,
                    "message": "Invalid request",
                    "error": [{"code": "bad_request", "message": detail}]
                })
            );
        }
    }

    #[tokio::test]
    async fn oversized_json_uses_the_starter_kit_response() {
        let app = app().layer(DefaultBodyLimit::max(4));
        let reply = send(&app, request(Method::POST, "/", Some(ID), "{\"count\":1}")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 413,
                "status": false,
                "message": "Request body too large",
                "error": [{"code": "payload_too_large", "message": "The request body exceeds the size limit"}]
            })
        );
    }

    #[tokio::test]
    async fn unsupported_json_media_type_uses_the_starter_kit_response() {
        let mut request = request(Method::POST, "/", Some(ID), "{\"count\":1}");
        request.headers_mut().remove("content-type");
        let reply = send(&app(), request).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 415,
                "status": false,
                "message": "Unsupported media type",
                "error": [{"code": "unsupported_media_type", "message": "Content-Type must be application/json"}]
            })
        );
    }
}
