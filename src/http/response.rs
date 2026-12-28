use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use uuid::Uuid;

use crate::page::Page;

const SUCCESS: &str = "success";

tokio::task_local! {
    pub(crate) static REQUEST_ID: Uuid;
}

pub(crate) fn request_id() -> Uuid {
    REQUEST_ID.try_with(|id| *id).unwrap_or_default()
}

#[derive(Serialize)]
pub(crate) struct ErrorDetail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) field: Option<&'static str>,
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl From<crate::field::FieldError> for ErrorDetail {
    fn from(error: crate::field::FieldError) -> Self {
        Self {
            field: Some(error.field),
            code: error.code,
            message: error.message,
        }
    }
}

#[derive(Serialize)]
struct Envelope<T> {
    log_id: Uuid,
    code: u16,
    status: bool,
    message: &'static str,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pagination: Option<Pagination>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    error: Vec<ErrorDetail>,
}

#[derive(Serialize)]
struct Pagination {
    total_data: i64,
    total_pages: i64,
    current_page: i64,
    next_page: bool,
    prev_page: bool,
    limit: i64,
}

pub(crate) fn success<T: Serialize>(status: StatusCode, data: T) -> Response {
    respond(status, SUCCESS, None, Some(data), Vec::new())
}

pub(crate) fn success_empty() -> Response {
    respond(StatusCode::OK, SUCCESS, None, None::<()>, Vec::new())
}

pub(crate) fn paginated<T, U: Serialize>(page: Page<T>, map: impl Fn(T) -> U) -> Response {
    let (current_page, limit) = (page.request.page(), page.request.limit());
    let total_pages = (page.total + limit - 1) / limit;
    let pagination = Pagination {
        total_data: page.total,
        total_pages,
        current_page,
        next_page: current_page < total_pages,
        prev_page: current_page > 1,
        limit,
    };
    let data: Vec<U> = page.items.into_iter().map(map).collect();
    respond(
        StatusCode::OK,
        SUCCESS,
        Some(pagination),
        Some(data),
        Vec::new(),
    )
}

pub(crate) fn failure(
    status: StatusCode,
    message: &'static str,
    error: Vec<ErrorDetail>,
) -> Response {
    respond(status, message, None, None::<()>, error)
}

fn respond<T: Serialize>(
    status: StatusCode,
    message: &'static str,
    pagination: Option<Pagination>,
    data: Option<T>,
    error: Vec<ErrorDetail>,
) -> Response {
    let envelope = Envelope {
        log_id: request_id(),
        code: status.as_u16(),
        status: status.is_success(),
        message,
        pagination,
        data,
        error,
    };
    (status, Json(envelope)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::extract::log_id_middleware;
    use crate::http::testing::{ID, request, send};
    use crate::page::{Page, PageRequest};
    use axum::Router;
    use axum::http::{Method, StatusCode};
    use axum::middleware::from_fn;
    use axum::routing::get;
    use serde_json::json;

    #[tokio::test]
    async fn success_envelope_matches_the_starter_kit() {
        let app = Router::new()
            .route(
                "/",
                get(|| async { success(StatusCode::CREATED, json!({"a": 1})) }),
            )
            .layer(from_fn(log_id_middleware));
        let reply = send(&app, request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 201,
                "status": true,
                "message": "success",
                "data": {"a": 1}
            })
        );
        assert!(!reply.headers.contains_key("x-request-id"));
    }

    #[tokio::test]
    async fn empty_success_omits_data() {
        let app = Router::new()
            .route("/", get(|| async { success_empty() }))
            .layer(from_fn(log_id_middleware));
        let reply = send(&app, request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 200,
                "status": true,
                "message": "success"
            })
        );
    }

    #[tokio::test]
    async fn paginated_success_matches_the_starter_kit() {
        let app = Router::new()
            .route(
                "/",
                get(|| async {
                    match PageRequest::new(1, 2) {
                        Ok(request) => paginated(
                            Page {
                                items: vec![1, 2],
                                total: 3,
                                request,
                            },
                            |item| item * 10,
                        ),
                        Err(_) => success_empty(),
                    }
                }),
            )
            .layer(from_fn(log_id_middleware));
        let reply = send(&app, request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 200,
                "status": true,
                "message": "success",
                "total_data": 3,
                "total_pages": 2,
                "current_page": 1,
                "next_page": true,
                "prev_page": false,
                "limit": 2,
                "data": [10, 20]
            })
        );
    }

    #[tokio::test]
    async fn page_past_the_end_has_no_next_page() {
        let app = Router::new()
            .route(
                "/",
                get(|| async {
                    match PageRequest::new(9, 2) {
                        Ok(request) => paginated(
                            Page::<i64> {
                                items: Vec::new(),
                                total: 3,
                                request,
                            },
                            |item| item,
                        ),
                        Err(_) => success_empty(),
                    }
                }),
            )
            .layer(from_fn(log_id_middleware));
        let reply = send(&app, request(Method::GET, "/", Some(ID), "")).await;
        assert_eq!(
            reply.body,
            json!({
                "log_id": ID,
                "code": 200,
                "status": true,
                "message": "success",
                "total_data": 3,
                "total_pages": 2,
                "current_page": 9,
                "next_page": false,
                "prev_page": true,
                "limit": 2,
                "data": []
            })
        );
    }
}
