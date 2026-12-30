mod common;

use std::{error::Error, net::SocketAddr, time::Duration};

use authkit::{Kit, role::USER};
use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &str,
    address: SocketAddr,
) -> Result<Reply, Box<dyn Error + Send + Sync>> {
    let mut request = Request::new(Body::from(body.to_owned()));
    *request.method_mut() = method;
    *request.uri_mut() = Uri::try_from(path.to_owned())?;
    request
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    if let Some(token) = token {
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {token}").parse::<HeaderValue>()?,
        );
    }
    request.extensions_mut().insert(ConnectInfo(address));
    let response = match app.clone().oneshot(request).await {
        Ok(response) => response,
        Err(error) => match error {},
    };
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok(Reply {
        status,
        headers,
        body: serde_json::from_slice(&bytes)?,
    })
}

fn address(ip: [u8; 4]) -> SocketAddr {
    SocketAddr::from((ip, 40000))
}

#[sqlx::test(migrations = false)]
async fn auth_routes_manage_login_sessions_and_password(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool.clone(), common::redis().await?, None)?;
    common::create_user(
        &kit,
        &pool,
        "Account Owner",
        "owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let client = address([192, 0, 2, 10]);

    let unknown = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"unknown@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 12]),
    )
    .await?;
    let wrong = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"owner@example.test","password":"Wrong@Pass9"}"#,
        address([192, 0, 2, 13]),
    )
    .await?;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.headers["www-authenticate"], "Bearer");
    let mut unknown_body = unknown.body;
    let mut wrong_body = wrong.body;
    if let Some(body) = unknown_body.as_object_mut() {
        body.remove("log_id");
    }
    if let Some(body) = wrong_body.as_object_mut() {
        body.remove("log_id");
    }
    assert_eq!(unknown_body, wrong_body);

    let malformed_email = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"not-an-email","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 14]),
    )
    .await?;
    assert_eq!(malformed_email.status, StatusCode::BAD_REQUEST);

    let login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":" Owner@Example.test ","password":"Strong@Pass9"}"#,
        client,
    )
    .await?;
    assert_eq!(login.status, StatusCode::OK);
    assert_eq!(login.body["data"]["expires_in"], json!(900));
    assert_eq!(
        login.body["data"].as_object().map(|data| data.len()),
        Some(3)
    );
    let access = login.body["data"]["access_token"]
        .as_str()
        .ok_or("login omitted access token")?;
    let refresh = login.body["data"]["refresh_token"]
        .as_str()
        .ok_or("login omitted refresh token")?;

    let me = send(&app, Method::GET, "/api/auth/me", Some(access), "", client).await?;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["data"]["email"], json!("owner@example.test"));
    assert_eq!(me.body["data"]["permissions"], json!([]));

    let renamed = send(
        &app,
        Method::PUT,
        "/api/auth/me",
        Some(access),
        r#"{"name":"New Owner"}"#,
        client,
    )
    .await?;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.body["data"]["name"], json!("New Owner"));

    let unknown_field = send(
        &app,
        Method::PUT,
        "/api/auth/me",
        Some(access),
        r#"{"name":"Owner","extra":true}"#,
        client,
    )
    .await?;
    assert_eq!(unknown_field.status, StatusCode::BAD_REQUEST);

    let sessions = send(
        &app,
        Method::GET,
        "/api/auth/sessions",
        Some(access),
        "",
        client,
    )
    .await?;
    assert_eq!(sessions.status, StatusCode::OK);
    assert_eq!(sessions.body["data"][0]["current"], json!(true));
    assert!(
        sessions.body["data"][0]["login_at"]
            .as_str()
            .is_some_and(|timestamp| timestamp.ends_with('Z'))
    );

    common::create_user(
        &kit,
        &pool,
        "Other Owner",
        "other-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let other_login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"other-owner@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 15]),
    )
    .await?;
    let other_access = other_login.body["data"]["access_token"]
        .as_str()
        .ok_or("other login omitted access token")?;
    let other_sessions = send(
        &app,
        Method::GET,
        "/api/auth/sessions",
        Some(other_access),
        "",
        address([192, 0, 2, 15]),
    )
    .await?;
    let other_session_id = other_sessions.body["data"][0]["id"]
        .as_str()
        .ok_or("other session omitted id")?;
    let wrong_owner_path = format!("/api/auth/sessions/{other_session_id}");
    let wrong_owner_delete = send(
        &app,
        Method::DELETE,
        &wrong_owner_path,
        Some(access),
        "",
        client,
    )
    .await?;
    assert_eq!(wrong_owner_delete.status, StatusCode::NOT_FOUND);

    let refreshed = send(
        &app,
        Method::POST,
        "/api/auth/refresh",
        None,
        &json!({"refresh_token": refresh}).to_string(),
        address([192, 0, 2, 11]),
    )
    .await?;
    assert_eq!(refreshed.status, StatusCode::OK);
    let refreshed_access = refreshed.body["data"]["access_token"]
        .as_str()
        .ok_or("refresh omitted access token")?;

    let old_password = send(
        &app,
        Method::PUT,
        "/api/auth/password",
        Some(refreshed_access),
        r#"{"current_password":"Wrong@Pass9","new_password":"Better@Pass8"}"#,
        client,
    )
    .await?;
    assert_eq!(old_password.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        old_password.body["error"][0]["field"],
        json!("current_password")
    );

    let unchanged_password = send(
        &app,
        Method::PUT,
        "/api/auth/password",
        Some(refreshed_access),
        r#"{"current_password":"Strong@Pass9","new_password":"Strong@Pass9"}"#,
        client,
    )
    .await?;
    assert_eq!(unchanged_password.status, StatusCode::BAD_REQUEST);

    let changed_password = send(
        &app,
        Method::PUT,
        "/api/auth/password",
        Some(refreshed_access),
        r#"{"current_password":"Strong@Pass9","new_password":"Better@Pass8"}"#,
        client,
    )
    .await?;
    assert_eq!(changed_password.status, StatusCode::OK);
    let new_access = changed_password.body["data"]["access_token"]
        .as_str()
        .ok_or("password change omitted access token")?;

    for stale in [access, refreshed_access] {
        assert_eq!(
            send(&app, Method::GET, "/api/auth/me", Some(stale), "", client)
                .await?
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/api/auth/me",
            Some(new_access),
            "",
            client
        )
        .await?
        .status,
        StatusCode::OK
    );

    assert_eq!(
        send(
            &app,
            Method::DELETE,
            "/api/auth/sessions",
            Some(new_access),
            "",
            client,
        )
        .await?
        .status,
        StatusCode::OK
    );
    let remaining = send(
        &app,
        Method::GET,
        "/api/auth/sessions",
        Some(new_access),
        "",
        client,
    )
    .await?;
    assert_eq!(remaining.body["data"].as_array().map(Vec::len), Some(1));
    assert_eq!(remaining.body["data"][0]["current"], json!(true));

    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/auth/logout",
            Some(new_access),
            "",
            client,
        )
        .await?
        .status,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/api/auth/me",
            Some(new_access),
            "",
            client
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/auth/logout",
            Some(new_access),
            "",
            client,
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );

    Ok(())
}

#[sqlx::test(migrations = false)]
async fn sessions_list_newest_first_with_rfc3339_utc_timestamps(pool: PgPool) -> TestResult {
    use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool.clone(), common::redis().await?, None)?;
    common::create_user(
        &kit,
        &pool,
        "Session Owner",
        "session-order@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let mut latest_access = String::new();
    for octet in 120..123_u8 {
        let login = send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"session-order@example.test","password":"Strong@Pass9"}"#,
            address([192, 0, 2, octet]),
        )
        .await?;
        assert_eq!(login.status, StatusCode::OK);
        latest_access = login.body["data"]["access_token"]
            .as_str()
            .ok_or("login omitted access token")?
            .to_owned();
    }

    let sessions = send(
        &app,
        Method::GET,
        "/api/auth/sessions",
        Some(&latest_access),
        "",
        address([192, 0, 2, 122]),
    )
    .await?;
    assert_eq!(sessions.status, StatusCode::OK);
    let sessions = sessions.body["data"]
        .as_array()
        .ok_or("session list omitted data")?;
    assert_eq!(sessions.len(), 3);
    let mut activity = Vec::with_capacity(sessions.len());
    for (index, session) in sessions.iter().enumerate() {
        assert_eq!(session["current"], json!(index == 0));
        for field in ["login_at", "last_activity"] {
            let value = session[field]
                .as_str()
                .ok_or("session omitted a timestamp")?;
            let timestamp = OffsetDateTime::parse(value, &Rfc3339)?;
            assert_eq!(timestamp.offset(), UtcOffset::UTC);
            if field == "last_activity" {
                activity.push(timestamp);
            }
        }
    }
    assert!(activity.windows(2).all(|pair| pair[0] > pair[1]));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn refresh_reuse_revokes_the_rotated_session(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool.clone(), common::redis().await?, None)?;
    common::create_user(
        &kit,
        &pool,
        "Refresh Owner",
        "refresh-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"refresh-owner@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 30]),
    )
    .await?;
    let refresh = login.body["data"]["refresh_token"]
        .as_str()
        .ok_or("login omitted refresh token")?;
    let rotated = send(
        &app,
        Method::POST,
        "/api/auth/refresh",
        None,
        &json!({"refresh_token": refresh}).to_string(),
        address([192, 0, 2, 31]),
    )
    .await?;
    assert_eq!(rotated.status, StatusCode::OK);
    let rotated_access = rotated.body["data"]["access_token"]
        .as_str()
        .ok_or("refresh omitted access token")?;

    let replay = send(
        &app,
        Method::POST,
        "/api/auth/refresh",
        None,
        &json!({"refresh_token": refresh}).to_string(),
        address([192, 0, 2, 32]),
    )
    .await?;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/api/auth/me",
            Some(rotated_access),
            "",
            address([192, 0, 2, 30]),
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn concurrent_refresh_reuse_revokes_both_access_paths(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool.clone(), common::redis().await?, None)?;
    common::create_user(
        &kit,
        &pool,
        "Concurrent Owner",
        "concurrent-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"concurrent-owner@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 35]),
    )
    .await?;
    let refresh = login.body["data"]["refresh_token"]
        .as_str()
        .ok_or("login omitted refresh token")?
        .to_owned();
    let mut requests = tokio::task::JoinSet::new();
    for octet in [36, 37] {
        let app = app.clone();
        let refresh = refresh.clone();
        requests.spawn(async move {
            send(
                &app,
                Method::POST,
                "/api/auth/refresh",
                None,
                &json!({"refresh_token": refresh}).to_string(),
                address([192, 0, 2, octet]),
            )
            .await
        });
    }
    let mut success = None;
    let mut rejected = 0;
    while let Some(result) = requests.join_next().await {
        let reply = result??;
        match reply.status {
            StatusCode::OK => {
                success = Some(
                    reply.body["data"]["access_token"]
                        .as_str()
                        .ok_or("refresh omitted access token")?
                        .to_owned(),
                );
            }
            StatusCode::UNAUTHORIZED => rejected += 1,
            status => return Err(format!("unexpected refresh status: {status}").into()),
        }
    }
    assert_eq!(rejected, 1);
    let access = success.ok_or("both refresh attempts failed")?;
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/api/auth/me",
            Some(&access),
            "",
            address([192, 0, 2, 35])
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn login_racing_password_change_refuses_old_tokens(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool.clone(), common::redis().await?, None)?;
    let email = "password-race@example.test";
    common::create_user(&kit, &pool, "Password Race", email, "Strong@Pass9", USER).await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let initial_login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        &json!({"email": email, "password": "Strong@Pass9"}).to_string(),
        address([192, 0, 2, 120]),
    )
    .await?;
    let mut access = initial_login.body["data"]["access_token"]
        .as_str()
        .ok_or("initial login omitted access token")?
        .to_owned();
    let mut current_password = "Strong@Pass9".to_owned();

    for (round, new_password) in ["Better@Pass8", "Another@Pass7", "Fresh@Pass6"]
        .into_iter()
        .enumerate()
    {
        let address = address([192, 0, 2, 121 + u8::try_from(round)?]);
        let login_body = json!({"email": email, "password": &current_password}).to_string();
        let change_body = json!({
            "current_password": &current_password,
            "new_password": new_password,
        })
        .to_string();
        let (login, change) = tokio::join!(
            send(
                &app,
                Method::POST,
                "/api/auth/login",
                None,
                &login_body,
                address,
            ),
            send(
                &app,
                Method::PUT,
                "/api/auth/password",
                Some(&access),
                &change_body,
                address,
            )
        );
        let login = login?;
        let change = change?;
        assert_eq!(change.status, StatusCode::OK);
        match login.status {
            StatusCode::OK => {
                let old_access = login.body["data"]["access_token"]
                    .as_str()
                    .ok_or("raced login omitted access token")?;
                let old_refresh = login.body["data"]["refresh_token"]
                    .as_str()
                    .ok_or("raced login omitted refresh token")?;
                assert_eq!(
                    send(
                        &app,
                        Method::GET,
                        "/api/auth/me",
                        Some(old_access),
                        "",
                        address,
                    )
                    .await?
                    .status,
                    StatusCode::UNAUTHORIZED
                );
                assert_eq!(
                    send(
                        &app,
                        Method::POST,
                        "/api/auth/refresh",
                        None,
                        &json!({"refresh_token": old_refresh}).to_string(),
                        address,
                    )
                    .await?
                    .status,
                    StatusCode::UNAUTHORIZED
                );
            }
            StatusCode::UNAUTHORIZED => {}
            status => return Err(format!("unexpected raced login status: {status}").into()),
        }
        access = change.body["data"]["access_token"]
            .as_str()
            .ok_or("password change omitted access token")?
            .to_owned();
        current_password = new_password.to_owned();
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn refresh_racing_session_delete_refuses_every_token(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool.clone(), common::redis().await?, None)?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    for round in 0..3_u8 {
        let email = format!("refresh-delete-{round}@example.test");
        common::create_user(&kit, &pool, "Refresh Delete", &email, "Strong@Pass9", USER).await?;
        let address = address([192, 0, 2, 130 + round]);
        let login = send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            &json!({"email": email, "password": "Strong@Pass9"}).to_string(),
            address,
        )
        .await?;
        let access = login.body["data"]["access_token"]
            .as_str()
            .ok_or("login omitted access token")?
            .to_owned();
        let refresh = login.body["data"]["refresh_token"]
            .as_str()
            .ok_or("login omitted refresh token")?
            .to_owned();
        let sessions = send(
            &app,
            Method::GET,
            "/api/auth/sessions",
            Some(&access),
            "",
            address,
        )
        .await?;
        let session_id = sessions.body["data"][0]["id"]
            .as_str()
            .ok_or("session list omitted session id")?;
        let delete_path = format!("/api/auth/sessions/{session_id}");
        let refresh_body = json!({"refresh_token": refresh}).to_string();
        let (rotated, deleted) = tokio::join!(
            send(
                &app,
                Method::POST,
                "/api/auth/refresh",
                None,
                &refresh_body,
                address,
            ),
            send(
                &app,
                Method::DELETE,
                &delete_path,
                Some(&access),
                "",
                address,
            )
        );
        let rotated = rotated?;
        let deleted = deleted?;
        assert!(matches!(
            rotated.status,
            StatusCode::OK | StatusCode::UNAUTHORIZED
        ));
        assert!(matches!(
            deleted.status,
            StatusCode::OK | StatusCode::UNAUTHORIZED
        ));

        assert_eq!(
            send(
                &app,
                Method::GET,
                "/api/auth/me",
                Some(&access),
                "",
                address,
            )
            .await?
            .status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(
                &app,
                Method::POST,
                "/api/auth/refresh",
                None,
                &refresh_body,
                address,
            )
            .await?
            .status,
            StatusCode::UNAUTHORIZED
        );
        if rotated.status == StatusCode::OK {
            let rotated_access = rotated.body["data"]["access_token"]
                .as_str()
                .ok_or("refresh omitted access token")?;
            let rotated_refresh = rotated.body["data"]["refresh_token"]
                .as_str()
                .ok_or("refresh omitted refresh token")?;
            assert_eq!(
                send(
                    &app,
                    Method::GET,
                    "/api/auth/me",
                    Some(rotated_access),
                    "",
                    address,
                )
                .await?
                .status,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                send(
                    &app,
                    Method::POST,
                    "/api/auth/refresh",
                    None,
                    &json!({"refresh_token": rotated_refresh}).to_string(),
                    address,
                )
                .await?
                .status,
                StatusCode::UNAUTHORIZED
            );
        }
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn blocked_login_pair_is_limited_before_database_access(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.limits.pair_failures = 1;
    let kit = Kit::new(config, pool.clone(), common::redis().await?, None)?;
    common::create_user(
        &kit,
        &pool,
        "Pair Order",
        "pair-order@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let address = address([192, 0, 2, 140]);
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"pair-order@example.test","password":"Wrong@Pass9"}"#,
            address,
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    pool.close().await;
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"pair-order@example.test","password":"Strong@Pass9"}"#,
            address,
        )
        .await?
        .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn oversized_login_password_is_invalid_credentials_and_counts_as_failed(
    pool: PgPool,
) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.limits.pair_failures = 1;
    let kit = Kit::new(config, pool.clone(), common::redis().await?, None)?;
    let email = "oversized-login@example.test";
    common::create_user(&kit, &pool, "Oversized Login", email, "Strong@Pass9", USER).await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let address = common::address([192, 0, 2, 141]);
    let body = json!({"email": email, "password": "x".repeat(73)}).to_string();

    // With no database left, only an answer that never looks up the account can be 401.
    pool.close().await;
    let reply = send(&app, Method::POST, "/api/auth/login", None, &body, address).await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body["message"], "Invalid email or password");
    assert_eq!(reply.body["error"][0]["code"], "invalid_credentials");

    let body = json!({"email": email, "password": "Strong@Pass9"}).to_string();
    let reply = send(&app, Method::POST, "/api/auth/login", None, &body, address).await?;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn login_refresh_and_password_share_the_auth_minute_limit(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.limits.auth_per_minute = 2;
    let kit = Kit::new(config, pool.clone(), common::redis().await?, None)?;
    common::create_user(
        &kit,
        &pool,
        "Shared Limit",
        "shared-limit@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let address = address([192, 0, 2, 141]);
    let login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"shared-limit@example.test","password":"Strong@Pass9"}"#,
        address,
    )
    .await?;
    assert_eq!(login.status, StatusCode::OK);
    let refresh = send(
        &app,
        Method::POST,
        "/api/auth/refresh",
        None,
        &json!({"refresh_token": login.body["data"]["refresh_token"]}).to_string(),
        address,
    )
    .await?;
    assert_eq!(refresh.status, StatusCode::OK);
    assert_eq!(
        send(
            &app,
            Method::PUT,
            "/api/auth/password",
            refresh.body["data"]["access_token"].as_str(),
            r#"{"current_password":"Strong@Pass9","new_password":"Better@Pass8"}"#,
            address,
        )
        .await?
        .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn correct_password_is_refused_during_an_email_pause(pool: PgPool) -> TestResult {
    use sha2::{Digest, Sha256};

    authkit::migrate(&pool).await?;
    let mut config = common::config();
    config.limits.email_max_delay = Duration::from_secs(5 * 60);
    let app_name = config.app_name.clone();
    let redis = common::redis().await?;
    let kit = Kit::new(config, pool.clone(), redis.clone(), None)?;
    common::create_user(
        &kit,
        &pool,
        "Email Pause",
        "email-pause@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let email_hash: String = Sha256::digest(b"email-pause@example.test")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let count_key = format!("{app_name}:auth:attempt:email:{email_hash}:count");
    let pause_key = format!("{app_name}:auth:attempt:email:{email_hash}:pause");
    let mut connection = redis.clone();
    let _: String = redis::cmd("SET")
        .arg(&count_key)
        // High enough for the maximum pause, so a slow password check cannot outlast it.
        .arg(25)
        .arg("PX")
        .arg(900_000)
        .query_async(&mut connection)
        .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let app_for_wrong = app.clone();
    let wrong_task = tokio::spawn(async move {
        send(
            &app_for_wrong,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"email-pause@example.test","password":"Wrong@Pass9"}"#,
            address([192, 0, 2, 142]),
        )
        .await
    });
    let pttl = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pttl: i64 = redis::cmd("PTTL")
                .arg(&pause_key)
                .query_async(&mut connection)
                .await?;
            if pttl > 0 {
                return Ok::<_, redis::RedisError>(pttl);
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    assert!((200_000..=300_000).contains(&pttl));
    let wrong = wrong_task.await??;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"email-pause@example.test","password":"Strong@Pass9"}"#,
            address([192, 0, 2, 143]),
        )
        .await?
        .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn login_pair_and_email_limits_block_expected_attempts(pool: PgPool) -> TestResult {
    use sha2::{Digest, Sha256};

    authkit::migrate(&pool).await?;
    let config = common::config();
    let app_name = config.app_name.clone();
    let redis = common::redis().await?;
    let kit = Kit::new(config, pool.clone(), redis.clone(), None)?;
    common::create_user(
        &kit,
        &pool,
        "Limit Owner",
        "limit-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let same_ip = address([192, 0, 2, 40]);
    for _ in 0..5 {
        assert_eq!(
            send(
                &app,
                Method::POST,
                "/api/auth/login",
                None,
                r#"{"email":"limit-owner@example.test","password":"Wrong@Pass9"}"#,
                same_ip,
            )
            .await?
            .status,
            StatusCode::UNAUTHORIZED
        );
    }
    let blocked = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"limit-owner@example.test","password":"Strong@Pass9"}"#,
        same_ip,
    )
    .await?;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers["retry-after"].to_str()?.parse::<u64>()? >= 1);

    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/auth/login",
            None,
            r#"{"email":"limit-owner@example.test","password":"Strong@Pass9"}"#,
            address([192, 0, 2, 41]),
        )
        .await?
        .status,
        StatusCode::OK
    );

    let email = "many-addresses@example.test";
    for octet in 50..55 {
        assert_eq!(
            send(
                &app,
                Method::POST,
                "/api/auth/login",
                None,
                &json!({"email": email, "password": "Wrong@Pass9"}).to_string(),
                address([192, 0, 2, octet]),
            )
            .await?
            .status,
            StatusCode::UNAUTHORIZED
        );
    }
    let app_for_trigger = app.clone();
    let trigger = tokio::spawn(async move {
        send(
            &app_for_trigger,
            Method::POST,
            "/api/auth/login",
            None,
            &json!({"email": "many-addresses@example.test", "password": "Wrong@Pass9"}).to_string(),
            address([192, 0, 2, 55]),
        )
        .await
    });
    let email_hash: String = Sha256::digest(email.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let pause_key = format!("{app_name}:auth:attempt:email:{email_hash}:pause");
    let mut connection = redis;
    let pttl = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pttl: i64 = redis::cmd("PTTL")
                .arg(&pause_key)
                .query_async(&mut connection)
                .await?;
            if pttl > 0 {
                return Ok::<_, redis::RedisError>(pttl);
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    assert!(pttl <= 1000);
    let extended: i64 = redis::cmd("PEXPIRE")
        .arg(&pause_key)
        .arg(300_000)
        .query_async(&mut connection)
        .await?;
    assert_eq!(extended, 1);
    let trigger = trigger.await??;
    assert_eq!(trigger.status, StatusCode::UNAUTHORIZED);
    let email_blocked = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        &json!({"email": email, "password": "Wrong@Pass9"}).to_string(),
        address([192, 0, 2, 56]),
    )
    .await?;
    assert_eq!(email_blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        email_blocked.headers["retry-after"]
            .to_str()?
            .parse::<u64>()?
            >= 1
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn parallel_login_attempts_only_verify_the_pair_limit(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool, common::redis().await?, None)?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..30 {
        let app = app.clone();
        requests.spawn(async move {
            send(
                &app,
                Method::POST,
                "/api/auth/login",
                None,
                r#"{"email":"parallel@example.test","password":"Wrong@Pass9"}"#,
                address([192, 0, 2, 60]),
            )
            .await
            .map(|reply| reply.status)
        });
    }
    let mut unauthorized = 0;
    let mut limited = 0;
    while let Some(result) = requests.join_next().await {
        match result?? {
            StatusCode::UNAUTHORIZED => unauthorized += 1,
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            status => return Err(format!("unexpected login status: {status}").into()),
        }
    }
    assert_eq!(unauthorized, 5);
    assert_eq!(limited, 25);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn auth_minute_limit_runs_before_body_parsing_and_groups_ipv6_by_64(
    pool: PgPool,
) -> TestResult {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool, common::redis().await?, None)?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let first = SocketAddr::new("2001:db8:1234:5678::1".parse()?, 40000);
    let second = SocketAddr::new("2001:db8:1234:5678:ffff::9".parse()?, 40000);
    for _ in 0..30 {
        assert_eq!(
            send(&app, Method::POST, "/api/auth/login", None, "{", first,)
                .await?
                .status,
            StatusCode::BAD_REQUEST
        );
    }
    let limited = send(&app, Method::POST, "/api/auth/login", None, "{", second).await?;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers.get("retry-after").is_some());
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn server_password_set_revokes_sessions_and_clears_email_limits(pool: PgPool) -> TestResult {
    use sha2::{Digest, Sha256};

    authkit::migrate(&pool).await?;
    let config = common::config();
    let app_name = config.app_name.clone();
    let redis = common::redis().await?;
    let kit = Kit::new(config, pool.clone(), redis.clone(), None)?;
    common::create_user(
        &kit,
        &pool,
        "Server Owner",
        "server-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let first = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"server-owner@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 80]),
    )
    .await?;
    let second = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"server-owner@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 81]),
    )
    .await?;
    let first_access = first.body["data"]["access_token"]
        .as_str()
        .ok_or("first login omitted access token")?;
    let second_access = second.body["data"]["access_token"]
        .as_str()
        .ok_or("second login omitted access token")?;

    let digest: String = Sha256::digest(b"server-owner@example.test")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let count_key = format!("{app_name}:auth:attempt:email:{digest}:count");
    let pause_key = format!("{app_name}:auth:attempt:email:{digest}:pause");
    let mut connection = redis.clone();
    for key in [&count_key, &pause_key] {
        let _: String = redis::cmd("SET")
            .arg(key)
            .arg("1")
            .query_async(&mut connection)
            .await?;
    }

    kit.set_password(" Server-Owner@Example.test ", "Different@Pass8")
        .await?;
    let remaining: i64 = redis::cmd("EXISTS")
        .arg(&count_key)
        .arg(&pause_key)
        .query_async(&mut connection)
        .await?;
    assert_eq!(remaining, 0);
    for access in [first_access, second_access] {
        assert_eq!(
            send(
                &app,
                Method::GET,
                "/api/auth/me",
                Some(access),
                "",
                address([192, 0, 2, 80])
            )
            .await?
            .status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert!(matches!(
        kit.set_password("missing@example.test", "Another@Pass8")
            .await,
        Err(authkit::AccountError::NotFound)
    ));
    assert!(matches!(
        kit.set_password("server-owner@example.test", "Different@Pass8")
            .await,
        Ok(())
    ));
    let relogin = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"server-owner@example.test","password":"Different@Pass8"}"#,
        address([192, 0, 2, 82]),
    )
    .await?;
    assert_eq!(relogin.status, StatusCode::OK);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn refresh_database_failure_leaves_the_refresh_token_usable(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let config = common::config();
    let redis = common::redis().await?;
    let kit = Kit::new(config.clone(), pool.clone(), redis.clone(), None)?;
    let email = format!("refresh-db-{}@example.test", uuid::Uuid::new_v4());
    common::create_user(
        &kit,
        &pool,
        "Refresh Database Owner",
        &email,
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        &json!({"email": email, "password": "Strong@Pass9"}).to_string(),
        address([192, 0, 2, 90]),
    )
    .await?;
    let refresh = login.body["data"]["refresh_token"]
        .as_str()
        .ok_or("login omitted refresh token")?;

    let closed_pool = PgPoolOptions::new()
        .connect_with(pool.connect_options().as_ref().clone())
        .await?;
    let failed_kit = Kit::new(config, closed_pool.clone(), redis, None)?;
    closed_pool.close().await;
    let failed_app = Router::new()
        .nest("/api", failed_kit.routes())
        .layer(failed_kit.layer());
    let failed = send(
        &failed_app,
        Method::POST,
        "/api/auth/refresh",
        None,
        &json!({"refresh_token": refresh}).to_string(),
        address([192, 0, 2, 91]),
    )
    .await?;
    assert_eq!(failed.status, StatusCode::INTERNAL_SERVER_ERROR);

    let retried = send(
        &app,
        Method::POST,
        "/api/auth/refresh",
        None,
        &json!({"refresh_token": refresh}).to_string(),
        address([192, 0, 2, 92]),
    )
    .await?;
    assert_eq!(retried.status, StatusCode::OK);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn redis_failure_after_server_password_write_is_reported_and_tokens_stay_dead(
    pool: PgPool,
) -> TestResult {
    use sha2::{Digest, Sha256};

    authkit::migrate(&pool).await?;
    let config = common::config();
    let app_name = config.app_name.clone();
    let redis = common::redis().await?;
    let kit = Kit::new(config.clone(), pool.clone(), redis.clone(), None)?;
    common::create_user(
        &kit,
        &pool,
        "Redis Password Owner",
        "redis-password-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"redis-password-owner@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 100]),
    )
    .await?;
    let old_access = login.body["data"]["access_token"]
        .as_str()
        .ok_or("login omitted access token")?;
    let failed_kit = Kit::new(config, pool.clone(), common::unavailable_redis()?, None)?;
    assert!(matches!(
        failed_kit
            .set_password("redis-password-owner@example.test", "Better@Pass8")
            .await,
        Err(authkit::AccountError::Redis(_))
    ));
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/api/auth/me",
            Some(old_access),
            "",
            address([192, 0, 2, 100]),
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    let relogin = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"redis-password-owner@example.test","password":"Better@Pass8"}"#,
        address([192, 0, 2, 101]),
    )
    .await?;
    assert_eq!(relogin.status, StatusCode::OK);
    let recovered_access = relogin.body["data"]["access_token"]
        .as_str()
        .ok_or("relogin omitted access token")?;
    let recovered_refresh = relogin.body["data"]["refresh_token"]
        .as_str()
        .ok_or("relogin omitted refresh token")?;

    let digest: String = Sha256::digest(b"redis-password-owner@example.test")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let count_key = format!("{app_name}:auth:attempt:email:{digest}:count");
    let pause_key = format!("{app_name}:auth:attempt:email:{digest}:pause");
    let mut connection = redis.clone();
    for key in [&count_key, &pause_key] {
        let _: String = redis::cmd("SET")
            .arg(key)
            .arg("1")
            .query_async(&mut connection)
            .await?;
    }

    assert!(matches!(
        kit.set_password("redis-password-owner@example.test", "Better@Pass8")
            .await,
        Ok(())
    ));
    let remaining: i64 = redis::cmd("EXISTS")
        .arg(&count_key)
        .arg(&pause_key)
        .query_async(&mut connection)
        .await?;
    assert_eq!(remaining, 0);
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/api/auth/me",
            Some(recovered_access),
            "",
            address([192, 0, 2, 101]),
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/auth/refresh",
            None,
            &json!({"refresh_token": recovered_refresh}).to_string(),
            address([192, 0, 2, 102]),
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn logout_when_redis_is_down_returns_service_unavailable(pool: PgPool) -> TestResult {
    authkit::migrate(&pool).await?;
    let config = common::config();
    let kit = Kit::new(config.clone(), pool.clone(), common::redis().await?, None)?;
    common::create_user(
        &kit,
        &pool,
        "Logout Owner",
        "logout-owner@example.test",
        "Strong@Pass9",
        USER,
    )
    .await?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    let login = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        r#"{"email":"logout-owner@example.test","password":"Strong@Pass9"}"#,
        address([192, 0, 2, 110]),
    )
    .await?;
    let access = login.body["data"]["access_token"]
        .as_str()
        .ok_or("login omitted access token")?;

    let failed_kit = Kit::new(config, pool, common::unavailable_redis()?, None)?;
    let failed_app = Router::new()
        .nest("/api", failed_kit.routes())
        .layer(failed_kit.layer());
    let logout = send(
        &failed_app,
        Method::POST,
        "/api/auth/logout",
        Some(access),
        "",
        address([192, 0, 2, 110]),
    )
    .await?;
    assert_eq!(logout.status, StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}
