pub(crate) mod client_ip;
pub(crate) mod error;
pub(crate) mod extract;
pub(crate) mod guard;
pub(crate) mod handler;
pub(crate) mod response;
pub(crate) mod web;

#[cfg(test)]
pub(crate) mod testing {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{
        HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header::CONTENT_TYPE,
    };
    use serde_json::Value;
    use tower::ServiceExt;

    pub(crate) const ID: &str = "0b8f6c1e-4f0a-4c63-9d3c-0c5a2f1f7a11";

    pub(crate) struct Reply {
        pub(crate) status: StatusCode,
        pub(crate) headers: HeaderMap,
        pub(crate) body: Value,
    }

    pub(crate) fn request(
        method: Method,
        uri: &'static str,
        request_id: Option<&'static str>,
        body: &str,
    ) -> Request<Body> {
        let mut request = Request::new(Body::from(body.to_owned()));
        *request.method_mut() = method;
        *request.uri_mut() = Uri::from_static(uri);
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(request_id) = request_id {
            request
                .headers_mut()
                .insert("x-request-id", HeaderValue::from_static(request_id));
        }
        request
    }

    pub(crate) async fn send(router: &Router, request: Request<Body>) -> Reply {
        let response = match router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(error) => match error {},
        };
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.unwrap_or_default();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }
}
