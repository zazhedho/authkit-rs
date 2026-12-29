mod common;

use std::{error::Error, time::Duration};

use authkit::{
    Kit,
    role::{ADMIN, SUPERADMIN, USER},
};
use axum::{
    Router,
    http::{Method, StatusCode},
};
use serde_json::Value;
use sqlx::PgPool;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::task::JoinSet;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const USERS: &str = "/api/users";
const AUTHORIZATION_LOCK_ID: i64 = 0x617574686b6974;

async fn context(pool: PgPool) -> Result<(Kit, Router), Box<dyn Error + Send + Sync>> {
    authkit::migrate(&pool).await?;
    let kit = Kit::new(common::config(), pool, common::redis().await?, None)?;
    let app = Router::new().nest("/api", kit.routes()).layer(kit.layer());
    Ok((kit, app))
}

async fn account(
    kit: &Kit,
    pool: &PgPool,
    name: &str,
    email: &str,
    role_id: Uuid,
) -> Result<Uuid, Box<dyn Error + Send + Sync>> {
    let id = kit.create_superadmin(name, email, "Strong@Pass9").await?;
    sqlx::query("UPDATE users SET role_id = $2 WHERE id = $1")
        .bind(id)
        .bind(role_id)
        .execute(pool)
        .await?;
    Ok(id)
}

async fn login(app: &Router, email: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
    let reply = common::send(
        app,
        Method::POST,
        "/api/auth/login",
        None,
        &serde_json::json!({"email": email, "password": "Strong@Pass9"}).to_string(),
        common::address([192, 0, 2, 71]),
    )
    .await?;
    if reply.status != StatusCode::OK {
        return Err(format!("login returned {}", reply.status).into());
    }
    reply.body["data"]["access_token"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "login omitted access token".into())
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Result<common::Reply, Box<dyn Error + Send + Sync>> {
    common::send(
        app,
        method,
        path,
        token,
        body,
        common::address([192, 0, 2, 72]),
    )
    .await
}

fn has_error(body: &Value, field: &str, code: &str) -> bool {
    body["error"].as_array().is_some_and(|errors| {
        errors
            .iter()
            .any(|error| error["field"] == field && error["code"] == code)
    })
}

async fn authorization_lock_waiters(pool: &PgPool) -> Result<i64, Box<dyn Error + Send + Sync>> {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks
         WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND locktype = 'advisory' AND NOT granted AND objsubid = 1
           AND classid = (($1::bigint >> 32)::oid)
           AND objid = ($1::bigint & 4294967295)::oid",
    )
    .bind(AUTHORIZATION_LOCK_ID)
    .fetch_one(pool)
    .await
    .map_err(Into::into)
}

async fn wait_for_authorization_lock_waiters(
    pool: &PgPool,
    expected: i64,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if authorization_lock_waiters(pool).await? >= expected {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "fewer than {expected} user requests waited for the authorization lock"
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn call_without_authorization_lock_wait(
    pool: &PgPool,
    app: &Router,
    method: Method,
    path: String,
    token: String,
    body: String,
) -> Result<common::Reply, Box<dyn Error + Send + Sync>> {
    let app = app.clone();
    let mut request =
        tokio::spawn(async move { call(&app, method, &path, Some(&token), &body).await });
    loop {
        tokio::select! {
            response = &mut request => return response?,
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                if authorization_lock_waiters(pool).await? > 0 {
                    request.abort();
                    return Err("user request waited for the shared authorization lock".into());
                }
            }
        }
    }
}

#[sqlx::test(migrations = false)]
async fn admin_crud_list_pagination_and_literal_search(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let admin = account(
        &kit,
        &pool,
        "Admin Owner",
        "users-admin@example.test",
        ADMIN,
    )
    .await?;
    let token = login(&app, "users-admin@example.test").await?;

    let created = call(
        &app,
        Method::POST,
        USERS,
        Some(&token),
        &serde_json::json!({
            "name": "Managed User",
            "email": "managed@example.test",
            "password": "Strong@Pass9",
            "role_id": USER,
        })
        .to_string(),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let user = &created.body["data"];
    assert_eq!(user["name"], "Managed User");
    assert_eq!(user["role"]["id"], USER.to_string());
    assert_eq!(user["role"]["name"], "user");
    assert_eq!(user["role"]["display_name"], "User");
    assert!(user.get("password_hash").is_none());
    for field in ["created_at", "updated_at"] {
        let timestamp = user[field].as_str().ok_or("user omitted timestamp")?;
        assert!(OffsetDateTime::parse(timestamp, &Rfc3339).is_ok());
    }
    let user_id = Uuid::parse_str(user["id"].as_str().ok_or("user omitted id")?)?;

    let fetched = call(
        &app,
        Method::GET,
        &format!("{USERS}/{user_id}"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fetched.body["data"]["id"], user_id.to_string());

    let updated = call(
        &app,
        Method::PUT,
        &format!("{USERS}/{user_id}"),
        Some(&token),
        &serde_json::json!({"name": "Changed User", "role_id": USER}).to_string(),
    )
    .await?;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["data"]["name"], "Changed User");

    let ids = [101, 102, 103].map(Uuid::from_u128);
    for (id, suffix) in ids.into_iter().zip(["a", "b", "c"]) {
        sqlx::query(
            "INSERT INTO users (id, name, email, password_hash, role_id, created_at)
             VALUES ($1, $2, $3, 'unused', $4, '2026-01-01T00:00:00Z')",
        )
        .bind(id)
        .bind(format!("Pagecase {suffix}"))
        .bind(format!("pagecase-{suffix}@example.test"))
        .bind(USER)
        .execute(&pool)
        .await?;
    }
    sqlx::query(
        "INSERT INTO users (id, name, email, password_hash, role_id)
         VALUES ($1, 'Percent% User', 'percent@example.test', 'unused', $2)",
    )
    .bind(Uuid::from_u128(104))
    .bind(USER)
    .execute(&pool)
    .await?;

    let first = call(
        &app,
        Method::GET,
        &format!("{USERS}?search=%20pagecase%20&page=1&limit=2"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.body["total_data"], 3);
    assert_eq!(first.body["total_pages"], 2);
    assert_eq!(first.body["next_page"], true);
    assert_eq!(first.body["prev_page"], false);
    assert_eq!(
        first.body["data"][0]["id"],
        Uuid::from_u128(103).to_string()
    );
    assert_eq!(
        first.body["data"][1]["id"],
        Uuid::from_u128(102).to_string()
    );
    let second = call(
        &app,
        Method::GET,
        &format!("{USERS}?search=pagecase&page=2&limit=2"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(second.body["total_data"], 3);
    assert_eq!(
        second.body["data"][0]["id"],
        Uuid::from_u128(101).to_string()
    );
    assert_eq!(second.body["prev_page"], true);
    let percent = call(
        &app,
        Method::GET,
        &format!("{USERS}?search=%25"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(percent.body["total_data"], 1);
    assert_eq!(
        percent.body["data"][0]["id"],
        Uuid::from_u128(104).to_string()
    );
    let too_long = call(
        &app,
        Method::GET,
        &format!("{USERS}?search={}", "a".repeat(201)),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(too_long.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&too_long.body, "search", "too_long"));

    let deleted = call(
        &app,
        Method::DELETE,
        &format!("{USERS}/{user_id}"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::OK);
    assert!(deleted.body.get("data").is_none());
    assert_ne!(admin, user_id);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn user_route_guards_and_reads_do_not_wait_for_the_authorization_lock(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    account(
        &kit,
        &pool,
        "Route Admin",
        "route-admin@example.test",
        ADMIN,
    )
    .await?;
    account(&kit, &pool, "Route User", "route-user@example.test", USER).await?;
    let target = account(
        &kit,
        &pool,
        "Route Target",
        "route-target@example.test",
        USER,
    )
    .await?;
    let admin_token = login(&app, "route-admin@example.test").await?;
    let ordinary_token = login(&app, "route-user@example.test").await?;

    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;

    let denied_body = serde_json::json!({"name": "Denied", "role_id": USER}).to_string();
    let requests = [
        (
            Method::GET,
            USERS.to_owned(),
            ordinary_token.clone(),
            String::new(),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::GET,
            format!("{USERS}/{target}"),
            ordinary_token.clone(),
            String::new(),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::POST,
            USERS.to_owned(),
            ordinary_token.clone(),
            serde_json::json!({
                "name": "Denied",
                "email": "denied-create@example.test",
                "password": "Strong@Pass9",
                "role_id": USER,
            })
            .to_string(),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::PUT,
            format!("{USERS}/{target}"),
            ordinary_token.clone(),
            denied_body.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::DELETE,
            format!("{USERS}/{target}"),
            ordinary_token,
            String::new(),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::GET,
            USERS.to_owned(),
            admin_token.clone(),
            String::new(),
            StatusCode::OK,
        ),
        (
            Method::GET,
            format!("{USERS}/{target}"),
            admin_token,
            String::new(),
            StatusCode::OK,
        ),
    ];
    for (method, path, token, body, expected) in requests {
        let response =
            call_without_authorization_lock_wait(&pool, &app, method, path, token, body).await?;
        assert_eq!(response.status, expected);
    }
    lock.rollback().await?;
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn stronger_roles_are_visible_but_not_manageable_and_superadmins_are_hidden(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let admin = account(
        &kit,
        &pool,
        "Admin Owner",
        "policy-admin@example.test",
        ADMIN,
    )
    .await?;
    let token = login(&app, "policy-admin@example.test").await?;
    let strong_role = Uuid::from_u128(20);
    let permission_id = Uuid::from_u128(21);
    sqlx::query("INSERT INTO roles (id, name, display_name) VALUES ($1, 'orders_manager', 'Orders Manager')")
        .bind(strong_role)
        .execute(&pool)
        .await?;
    sqlx::query("INSERT INTO permissions (id, resource, action) VALUES ($1, 'orders', 'view')")
        .bind(permission_id)
        .execute(&pool)
        .await?;
    sqlx::query("INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)")
        .bind(strong_role)
        .bind(permission_id)
        .execute(&pool)
        .await?;
    let stronger = account(
        &kit,
        &pool,
        "Outside User",
        "outside-user@example.test",
        strong_role,
    )
    .await?;
    let ordinary = account(
        &kit,
        &pool,
        "Ordinary User",
        "ordinary-user@example.test",
        USER,
    )
    .await?;

    let create_stronger = call(
        &app,
        Method::POST,
        USERS,
        Some(&token),
        &serde_json::json!({
            "name": "Cannot Assign",
            "email": "cannot-assign@example.test",
            "password": "Strong@Pass9",
            "role_id": strong_role,
        })
        .to_string(),
    )
    .await?;
    assert_eq!(create_stronger.status, StatusCode::FORBIDDEN);
    let view_stronger = call(
        &app,
        Method::GET,
        &format!("{USERS}/{stronger}"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(view_stronger.status, StatusCode::OK);
    let update_stronger = call(
        &app,
        Method::PUT,
        &format!("{USERS}/{stronger}"),
        Some(&token),
        &serde_json::json!({"name": "No Update", "role_id": USER}).to_string(),
    )
    .await?;
    assert_eq!(update_stronger.status, StatusCode::FORBIDDEN);
    let delete_stronger = call(
        &app,
        Method::DELETE,
        &format!("{USERS}/{stronger}"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(delete_stronger.status, StatusCode::FORBIDDEN);

    let assign_stronger_on_update = call(
        &app,
        Method::PUT,
        &format!("{USERS}/{ordinary}"),
        Some(&token),
        &serde_json::json!({"name": "Ordinary User", "role_id": strong_role}).to_string(),
    )
    .await?;
    assert_eq!(assign_stronger_on_update.status, StatusCode::FORBIDDEN);
    let ordinary_role: Uuid = sqlx::query_scalar("SELECT role_id FROM users WHERE id = $1")
        .bind(ordinary)
        .fetch_one(&pool)
        .await?;
    assert_eq!(ordinary_role, USER);

    let superadmin = kit
        .create_superadmin(
            "Hidden Superadmin",
            "hidden-superadmin@example.test",
            "Strong@Pass9",
        )
        .await?;
    for (method, body) in [
        (Method::GET, "".to_owned()),
        (
            Method::PUT,
            serde_json::json!({"name": "Hidden", "role_id": USER}).to_string(),
        ),
        (Method::DELETE, "".to_owned()),
    ] {
        let hidden = call(
            &app,
            method,
            &format!("{USERS}/{superadmin}"),
            Some(&token),
            &body,
        )
        .await?;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    }
    let assign_superadmin = call(
        &app,
        Method::POST,
        USERS,
        Some(&token),
        &serde_json::json!({
            "name": "No Promotion",
            "email": "no-promotion@example.test",
            "password": "Strong@Pass9",
            "role_id": SUPERADMIN,
        })
        .to_string(),
    )
    .await?;
    assert_eq!(assign_superadmin.status, StatusCode::BAD_REQUEST);
    assert!(has_error(
        &assign_superadmin.body,
        "role_id",
        "invalid_format"
    ));

    let list = call(&app, Method::GET, USERS, Some(&token), "").await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body["total_data"], 3);
    assert!(list.body["data"].as_array().is_some_and(|users| {
        users.iter().any(|user| user["id"] == stronger.to_string())
            && users.iter().any(|user| user["id"] == ordinary.to_string())
            && users
                .iter()
                .all(|user| user["id"] != superadmin.to_string())
    }));
    for search in ["Hidden%20Superadmin", "hidden-superadmin%40example.test"] {
        let hidden_search = call(
            &app,
            Method::GET,
            &format!("{USERS}?search={search}"),
            Some(&token),
            "",
        )
        .await?;
        assert_eq!(hidden_search.status, StatusCode::OK);
        assert_eq!(hidden_search.body["total_data"], 0);
        assert_eq!(hidden_search.body["data"], serde_json::json!([]));
    }
    assert_ne!(admin, superadmin);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn self_management_and_missing_role_validation(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let admin = account(&kit, &pool, "Self Owner", "self-owner@example.test", ADMIN).await?;
    let token = login(&app, "self-owner@example.test").await?;

    let rename = call(
        &app,
        Method::PUT,
        &format!("{USERS}/{admin}"),
        Some(&token),
        &serde_json::json!({"name": "Renamed Self", "role_id": ADMIN}).to_string(),
    )
    .await?;
    assert_eq!(rename.status, StatusCode::OK);
    assert_eq!(rename.body["data"]["name"], "Renamed Self");
    let change_self_role = call(
        &app,
        Method::PUT,
        &format!("{USERS}/{admin}"),
        Some(&token),
        &serde_json::json!({"name": "Renamed Self", "role_id": USER}).to_string(),
    )
    .await?;
    assert_eq!(change_self_role.status, StatusCode::FORBIDDEN);
    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("{USERS}/{admin}"),
            Some(&token),
            ""
        )
        .await?
        .status,
        StatusCode::FORBIDDEN
    );

    let unknown_role = Uuid::from_u128(999);
    let unknown = call(
        &app,
        Method::POST,
        USERS,
        Some(&token),
        &serde_json::json!({
            "name": "Unknown Role",
            "email": "unknown-role@example.test",
            "password": "Strong@Pass9",
            "role_id": unknown_role,
        })
        .to_string(),
    )
    .await?;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&unknown.body, "role_id", "invalid_format"));
    let target = Uuid::from_u128(997);
    sqlx::query(
        "INSERT INTO users (id, name, email, password_hash, role_id)
         VALUES ($1, 'Ordinary Target', 'ordinary-target@example.test', 'unused', $2)",
    )
    .bind(target)
    .bind(USER)
    .execute(&pool)
    .await?;
    for role_id in [unknown_role, SUPERADMIN] {
        let invalid_role = call(
            &app,
            Method::PUT,
            &format!("{USERS}/{target}"),
            Some(&token),
            &serde_json::json!({"name": "Ordinary Target", "role_id": role_id}).to_string(),
        )
        .await?;
        assert_eq!(invalid_role.status, StatusCode::BAD_REQUEST);
        assert!(has_error(&invalid_role.body, "role_id", "invalid_format"));
    }
    for method in [Method::GET, Method::PUT, Method::DELETE] {
        let body = if method == Method::PUT {
            serde_json::json!({"name": "Missing", "role_id": USER}).to_string()
        } else {
            String::new()
        };
        assert_eq!(
            call(
                &app,
                method,
                &format!("{USERS}/{}", Uuid::from_u128(998)),
                Some(&token),
                &body
            )
            .await?
            .status,
            StatusCode::NOT_FOUND
        );
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn deleting_user_revokes_sessions_and_allows_email_reuse(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let admin = account(
        &kit,
        &pool,
        "Delete Admin",
        "delete-admin@example.test",
        ADMIN,
    )
    .await?;
    let admin_token = login(&app, "delete-admin@example.test").await?;
    let target = account(&kit, &pool, "Delete Target", "reusable@example.test", USER).await?;
    let target_token = login(&app, "reusable@example.test").await?;

    let deleted = call(
        &app,
        Method::DELETE,
        &format!("{USERS}/{target}"),
        Some(&admin_token),
        "",
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::OK);
    assert_eq!(
        call(&app, Method::GET, "/api/auth/me", Some(&target_token), "")
            .await?
            .status,
        StatusCode::UNAUTHORIZED
    );
    let moved_role: Uuid = sqlx::query_scalar("SELECT role_id FROM users WHERE id = $1")
        .bind(target)
        .fetch_one(&pool)
        .await?;
    assert_eq!(moved_role, USER);

    let registered = call(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        r#"{"name":"Reused Email","email":"reusable@example.test","password":"Strong@Pass9"}"#,
    )
    .await?;
    assert_eq!(registered.status, StatusCode::CREATED);
    let replacement = Uuid::parse_str(
        registered.body["data"]["id"]
            .as_str()
            .ok_or("registration omitted id")?,
    )?;
    assert_ne!(replacement, target);
    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("{USERS}/{replacement}"),
            Some(&admin_token),
            "",
        )
        .await?
        .status,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("{USERS}/{replacement}"),
            Some(&admin_token),
            "",
        )
        .await?
        .status,
        StatusCode::NOT_FOUND
    );
    assert_ne!(admin, target);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn role_demotion_applies_on_the_next_request_without_ending_the_session(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let superadmin = kit
        .create_superadmin("Root Owner", "root-owner@example.test", "Strong@Pass9")
        .await?;
    let root_token = login(&app, "root-owner@example.test").await?;
    let admin = account(
        &kit,
        &pool,
        "Demoted Admin",
        "demoted-admin@example.test",
        ADMIN,
    )
    .await?;
    let admin_token = login(&app, "demoted-admin@example.test").await?;

    let demoted = call(
        &app,
        Method::PUT,
        &format!("{USERS}/{admin}"),
        Some(&root_token),
        &serde_json::json!({"name": "Demoted Admin", "role_id": USER}).to_string(),
    )
    .await?;
    assert_eq!(demoted.status, StatusCode::OK);
    assert_eq!(
        call(&app, Method::GET, USERS, Some(&admin_token), "")
            .await?
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, Method::GET, "/api/auth/me", Some(&admin_token), "")
            .await?
            .status,
        StatusCode::OK
    );
    assert_ne!(superadmin, admin);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn role_revoked_while_request_waits_for_the_advisory_lock_is_rechecked(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let admin = account(
        &kit,
        &pool,
        "Waiting Admin",
        "waiting-admin@example.test",
        ADMIN,
    )
    .await?;
    let token = login(&app, "waiting-admin@example.test").await?;
    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;

    let waiting_app = app.clone();
    let waiting_token = token.clone();
    let request = tokio::spawn(async move {
        call(
            &waiting_app,
            Method::POST,
            USERS,
            Some(&waiting_token),
            &serde_json::json!({
                "name": "Rejected After Lock",
                "email": "rejected-after-lock@example.test",
                "password": "Strong@Pass9",
                "role_id": USER,
            })
            .to_string(),
        )
        .await
    });
    wait_for_authorization_lock_waiters(&pool, 1).await?;
    sqlx::query("UPDATE users SET role_id = $2 WHERE id = $1")
        .bind(admin)
        .bind(USER)
        .execute(&pool)
        .await?;
    lock.commit().await?;

    assert_eq!(request.await??.status, StatusCode::FORBIDDEN);
    let rejected_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE email = 'rejected-after-lock@example.test' AND deleted_at IS NULL",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(rejected_count, 0);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn auth_version_changed_while_request_waits_for_lock_returns_unauthorized(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let admin = account(
        &kit,
        &pool,
        "Version Admin",
        "version-admin@example.test",
        ADMIN,
    )
    .await?;
    let token = login(&app, "version-admin@example.test").await?;
    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;

    let waiting_app = app.clone();
    let request = tokio::spawn(async move {
        call(
            &waiting_app,
            Method::PUT,
            &format!("{USERS}/{admin}"),
            Some(&token),
            &serde_json::json!({"name": "Version Admin", "role_id": ADMIN}).to_string(),
        )
        .await
    });
    wait_for_authorization_lock_waiters(&pool, 1).await?;
    sqlx::query("UPDATE users SET auth_version = auth_version + 1 WHERE id = $1")
        .bind(admin)
        .execute(&pool)
        .await?;
    lock.commit().await?;

    assert_eq!(request.await??.status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn concurrent_superadmins_cannot_remove_or_demote_each_other_to_zero(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let first = kit
        .create_superadmin("First Root", "first-root@example.test", "Strong@Pass9")
        .await?;
    let second = kit
        .create_superadmin("Second Root", "second-root@example.test", "Strong@Pass9")
        .await?;
    let first_token = login(&app, "first-root@example.test").await?;
    let second_token = login(&app, "second-root@example.test").await?;
    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;
    let mut requests = JoinSet::new();
    for (target, token) in [(second, first_token.clone()), (first, second_token.clone())] {
        let app = app.clone();
        requests.spawn(async move {
            call(
                &app,
                Method::DELETE,
                &format!("{USERS}/{target}"),
                Some(&token),
                "",
            )
            .await
        });
    }
    wait_for_authorization_lock_waiters(&pool, 2).await?;
    lock.commit().await?;
    let mut deleted = 0;
    let mut unauthorized = 0;
    while let Some(result) = requests.join_next().await {
        match result??.status {
            StatusCode::OK => deleted += 1,
            StatusCode::UNAUTHORIZED => unauthorized += 1,
            status => return Err(format!("unexpected delete race status: {status}").into()),
        }
    }
    assert_eq!((deleted, unauthorized), (1, 1));
    let superadmin_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE role_id = $1 AND deleted_at IS NULL")
            .bind(SUPERADMIN)
            .fetch_one(&pool)
            .await?;
    assert_eq!(superadmin_count, 1);
    let remaining: Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE role_id = $1 AND deleted_at IS NULL")
            .bind(SUPERADMIN)
            .fetch_one(&pool)
            .await?;
    let survivor_token = if remaining == first {
        &first_token
    } else {
        &second_token
    };
    let added = call(
        &app,
        Method::POST,
        USERS,
        Some(survivor_token),
        &serde_json::json!({
            "name": "Third Root",
            "email": "third-root@example.test",
            "password": "Strong@Pass9",
            "role_id": SUPERADMIN,
        })
        .to_string(),
    )
    .await?;
    assert_eq!(added.status, StatusCode::CREATED);
    let third_token = login(&app, "third-root@example.test").await?;
    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;
    let mut requests = JoinSet::new();
    for (target, token) in [
        (remaining, third_token),
        (
            Uuid::parse_str(
                added.body["data"]["id"]
                    .as_str()
                    .ok_or("creation omitted id")?,
            )?,
            survivor_token.clone(),
        ),
    ] {
        let app = app.clone();
        requests.spawn(async move {
            call(
                &app,
                Method::PUT,
                &format!("{USERS}/{target}"),
                Some(&token),
                &serde_json::json!({"name": "Demoted Root", "role_id": ADMIN}).to_string(),
            )
            .await
        });
    }
    wait_for_authorization_lock_waiters(&pool, 2).await?;
    lock.commit().await?;
    let mut updated = 0;
    let mut hidden = 0;
    while let Some(result) = requests.join_next().await {
        match result??.status {
            StatusCode::OK => updated += 1,
            StatusCode::NOT_FOUND => hidden += 1,
            status => return Err(format!("unexpected demote race status: {status}").into()),
        }
    }
    assert_eq!((updated, hidden), (1, 1));
    let remaining_superadmins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE role_id = $1 AND deleted_at IS NULL")
            .bind(SUPERADMIN)
            .fetch_one(&pool)
            .await?;
    assert_eq!(remaining_superadmins, 1);
    Ok(())
}
