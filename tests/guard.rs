#![cfg(feature = "testing")]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use authkit::{Kit, Scope, can, signed_in};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, Uri};
use axum::routing::get;
use tower::ServiceExt;

async fn send(app: Router, path: &'static str) -> axum::response::Response {
    let mut request = Request::new(Body::empty());
    *request.uri_mut() = Uri::from_static(path);
    app.oneshot(request)
        .await
        .unwrap_or_else(|never| match never {})
}

#[tokio::test]
async fn kit_layer_guards_authenticated_and_public_routes() {
    let unauthenticated = Kit::for_test(None);
    let unauthenticated_app = Router::new()
        .route(
            "/private",
            get(|| async { StatusCode::OK }).route_layer(signed_in()),
        )
        .route("/public", get(|| async { StatusCode::OK }))
        .layer(unauthenticated.layer());
    assert_eq!(
        send(unauthenticated_app.clone(), "/private").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(unauthenticated_app, "/public").await.status(),
        StatusCode::OK
    );

    let kit = Kit::for_test(Some(Scope::for_test(&[("orders", "read")])));
    let app = Router::new()
        .route(
            "/signed-in",
            get(|| async { StatusCode::OK }).route_layer(signed_in()),
        )
        .route(
            "/allowed",
            get(|_: Scope| async { StatusCode::OK }).layer(can("orders", "read")),
        )
        .route(
            "/denied",
            get(|_: Scope| async { StatusCode::OK }).layer(can("orders", "write")),
        )
        .route("/public", get(|| async { StatusCode::OK }))
        .layer(kit.layer());

    assert_eq!(
        send(app.clone(), "/signed-in").await.status(),
        StatusCode::OK
    );
    assert_eq!(send(app.clone(), "/allowed").await.status(), StatusCode::OK);
    let denied = send(app.clone(), "/denied").await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(denied.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    assert_eq!(
        body["error"][0]["message"],
        "The account lacks this permission"
    );
    assert_eq!(send(app, "/public").await.status(), StatusCode::OK);

    let router_layer_app = Router::new()
        .route("/", get(|| async { StatusCode::OK }))
        .layer(signed_in())
        .layer(kit.layer());
    assert_eq!(send(router_layer_app, "/").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn guards_and_scope_fail_closed_without_kit_layer() {
    let called = Arc::new(AtomicUsize::new(0));
    let signed_called = Arc::clone(&called);
    let can_called = Arc::clone(&called);
    let scope_called = Arc::clone(&called);
    let app = Router::new()
        .route(
            "/signed-in",
            get(move || async move {
                signed_called.fetch_add(1, Ordering::Relaxed);
                StatusCode::OK
            })
            .route_layer(signed_in()),
        )
        .route(
            "/can",
            get(move |_: Scope| async move {
                can_called.fetch_add(1, Ordering::Relaxed);
                StatusCode::OK
            })
            .route_layer(can("orders", "read")),
        )
        .route(
            "/scope",
            get(move |_: Scope| async move {
                scope_called.fetch_add(1, Ordering::Relaxed);
                StatusCode::OK
            }),
        );

    for path in ["/signed-in", "/can", "/scope"] {
        assert_eq!(
            send(app.clone(), path).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    for path in ["/can", "/scope"] {
        let mut request = Request::new(Body::empty());
        *request.uri_mut() = Uri::from_static(path);
        request.extensions_mut().insert(Scope::for_test(&[]));
        assert_eq!(
            app.clone()
                .oneshot(request)
                .await
                .unwrap_or_else(|never| match never {})
                .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    assert_eq!(called.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn nested_router_applies_group_auth_and_inner_permission_guard() {
    let kit = Kit::for_test(Some(Scope::for_test(&[("orders", "read")])));
    let group = Router::new()
        .route(
            "/orders",
            get(|_: Scope| async { StatusCode::OK }).layer(can("orders", "read")),
        )
        .route_layer(signed_in());
    let app = Router::new().nest("/api", group).layer(kit.layer());

    assert_eq!(send(app, "/api/orders").await.status(), StatusCode::OK);
}
