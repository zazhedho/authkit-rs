mod common;

use std::error::Error;

use authkit::role::{ADMIN, SUPERADMIN, USER};
use axum::{
    Router,
    http::{Method, StatusCode},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::task::JoinSet;
use uuid::Uuid;

use common::{
    AUTHORIZATION_LOCK_ID, TestResult, account, call, context, has_error, insert_permission, login,
    wait_for_authorization_lock_waiters,
};

const ROLES: &str = "/api/roles";
const PERMISSIONS: &str = "/api/permissions";

async fn create_role(
    app: &Router,
    token: &str,
    name: &str,
) -> Result<(Uuid, Value), Box<dyn Error + Send + Sync>> {
    let response = call(
        app,
        Method::POST,
        ROLES,
        Some(token),
        &json!({"name": name, "display_name": "Test Role"}).to_string(),
    )
    .await?;
    let id = response.body["data"]["id"]
        .as_str()
        .ok_or("role creation omitted id")?;
    Ok((Uuid::parse_str(id)?, response.body))
}

async fn actor_role(
    pool: &PgPool,
    name: &str,
    permissions: &[(&str, &str)],
) -> Result<Uuid, Box<dyn Error + Send + Sync>> {
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, name, display_name) VALUES ($1, $2, $2)")
        .bind(role_id)
        .bind(name)
        .execute(pool)
        .await?;
    for (resource, action) in permissions {
        let permission_id = insert_permission(pool, resource, action, "Test permission").await?;
        common::grant_permission(pool, role_id, permission_id).await?;
    }
    Ok(role_id)
}

async fn permission_id(pool: &PgPool, resource: &str, action: &str) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM permissions WHERE resource = $1 AND action = $2")
        .bind(resource)
        .bind(action)
        .fetch_one(pool)
        .await
}

#[sqlx::test(migrations = false)]
async fn superadmin_can_create_read_update_and_delete_roles(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    kit.create_superadmin("Role Owner", "role-owner@example.test", "Strong@Pass9")
        .await?;
    let token = login(&app, "role-owner@example.test").await?;

    for name in [
        "a".to_owned(),
        "A_role".to_owned(),
        format!("a{}", "x".repeat(50)),
    ] {
        let invalid_name = call(
            &app,
            Method::POST,
            ROLES,
            Some(&token),
            &json!({"name": name, "display_name": "Role"}).to_string(),
        )
        .await?;
        assert_eq!(invalid_name.status, StatusCode::BAD_REQUEST);
        assert!(has_error(&invalid_name.body, "name", "invalid_format"));
    }
    let invalid_display = call(
        &app,
        Method::POST,
        ROLES,
        Some(&token),
        r#"{"name":"valid_role","display_name":"  "}"#,
    )
    .await?;
    assert_eq!(invalid_display.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&invalid_display.body, "display_name", "required"));
    let long_display = call(
        &app,
        Method::POST,
        ROLES,
        Some(&token),
        &json!({
            "name": "long_display",
            "display_name": "x".repeat(101),
        })
        .to_string(),
    )
    .await?;
    assert_eq!(long_display.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&long_display.body, "display_name", "too_long"));
    let long_description = call(
        &app,
        Method::POST,
        ROLES,
        Some(&token),
        &json!({
            "name": "long_description",
            "display_name": "Long Description",
            "description": "x".repeat(501),
        })
        .to_string(),
    )
    .await?;
    assert_eq!(long_description.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&long_description.body, "description", "too_long"));

    let (role_id, created) = create_role(&app, &token, "orders_manager").await?;
    assert_eq!(created["code"], 201);
    assert_eq!(created["data"]["name"], "orders_manager");
    assert_eq!(created["data"]["display_name"], "Test Role");
    assert_eq!(created["data"]["description"], Value::Null);
    assert_eq!(created["data"]["is_system"], false);
    for field in ["created_at", "updated_at"] {
        assert!(created["data"][field].as_str().is_some());
    }
    assert!(created["data"].get("permissions").is_none());

    let duplicate = call(
        &app,
        Method::POST,
        ROLES,
        Some(&token),
        r#"{"name":"orders_manager","display_name":"Duplicate"}"#,
    )
    .await?;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert!(has_error(&duplicate.body, "name", "conflict"));

    let fetched = call(
        &app,
        Method::GET,
        &format!("{ROLES}/{role_id}"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fetched.body["data"]["id"], role_id.to_string());
    assert_eq!(fetched.body["data"]["permissions"], json!([]));

    let updated = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{role_id}"),
        Some(&token),
        r#"{"display_name":"  Order Manager  ","description":"   "}"#,
    )
    .await?;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["data"]["display_name"], "Order Manager");
    assert_eq!(updated.body["data"]["description"], Value::Null);
    assert!(updated.body["data"].get("permissions").is_none());

    let deleted = call(
        &app,
        Method::DELETE,
        &format!("{ROLES}/{role_id}"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::OK);
    assert!(deleted.body.get("data").is_none());
    assert_eq!(
        call(
            &app,
            Method::GET,
            &format!("{ROLES}/{role_id}"),
            Some(&token),
            "",
        )
        .await?
        .status,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn system_roles_and_superadmin_visibility_follow_the_actor(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let actor_role = actor_role(
        &pool,
        "role_operator",
        &[("roles", "view"), ("roles", "update"), ("roles", "delete")],
    )
    .await?;
    account(
        &kit,
        &pool,
        "Role Operator",
        "role-operator@example.test",
        actor_role,
    )
    .await?;
    account(
        &kit,
        &pool,
        "Built In Admin",
        "built-in-admin@example.test",
        ADMIN,
    )
    .await?;
    kit.create_superadmin("Role Root", "role-root@example.test", "Strong@Pass9")
        .await?;
    let token = login(&app, "role-operator@example.test").await?;
    let admin_token = login(&app, "built-in-admin@example.test").await?;
    let root_token = login(&app, "role-root@example.test").await?;

    let list = call(&app, Method::GET, ROLES, Some(&token), "").await?;
    assert_eq!(list.status, StatusCode::OK);
    assert!(list.body["data"].as_array().is_some_and(|roles| {
        roles
            .iter()
            .all(|role| role["id"] != SUPERADMIN.to_string())
    }));
    let names = list.body["data"]
        .as_array()
        .ok_or("role list omitted data")?
        .iter()
        .filter_map(|role| role["name"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let mut sorted_names = names.clone();
    sorted_names.sort();
    assert_eq!(names, sorted_names);
    for (method, suffix, body) in [
        (Method::GET, "", String::new()),
        (
            Method::PUT,
            "",
            r#"{"display_name":"Hidden","description":null}"#.to_owned(),
        ),
        (Method::DELETE, "", String::new()),
        (
            Method::PUT,
            "/permissions",
            r#"{"permission_ids":[]}"#.to_owned(),
        ),
    ] {
        for actor_token in [&token, &admin_token] {
            for role_id in [SUPERADMIN, Uuid::now_v7()] {
                let hidden = call(
                    &app,
                    method.clone(),
                    &format!("{ROLES}/{role_id}{suffix}"),
                    Some(actor_token),
                    &body,
                )
                .await?;
                let expected = if actor_token == &token || method == Method::GET {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::FORBIDDEN
                };
                assert_eq!(hidden.status, expected);
            }
        }
    }
    for (method, path, body) in [
        (
            Method::PUT,
            format!("{ROLES}/{ADMIN}"),
            r#"{"display_name":"Changed","description":null}"#.to_owned(),
        ),
        (
            Method::PUT,
            format!("{ROLES}/{ADMIN}/permissions"),
            r#"{"permission_ids":[]}"#.to_owned(),
        ),
        (Method::DELETE, format!("{ROLES}/{ADMIN}"), String::new()),
    ] {
        assert_eq!(
            call(&app, method, &path, Some(&token), &body).await?.status,
            StatusCode::FORBIDDEN
        );
    }

    let superadmin_permissions = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{SUPERADMIN}/permissions"),
        Some(&root_token),
        r#"{"permission_ids":[]}"#,
    )
    .await?;
    assert_eq!(superadmin_permissions.status, StatusCode::FORBIDDEN);
    let root_update = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{ADMIN}"),
        Some(&root_token),
        r#"{"display_name":"System Admin","description":"Updated by root"}"#,
    )
    .await?;
    assert_eq!(root_update.status, StatusCode::OK);
    assert_eq!(root_update.body["data"]["is_system"], true);
    let view_permission = permission_id(&pool, "roles", "view").await?;
    let root_permissions = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{ADMIN}/permissions"),
        Some(&root_token),
        &json!({"permission_ids": [view_permission]}).to_string(),
    )
    .await?;
    assert_eq!(root_permissions.status, StatusCode::OK);
    assert_eq!(
        root_permissions.body["data"]["permissions"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    for role_id in [SUPERADMIN, ADMIN, USER] {
        assert_eq!(
            call(
                &app,
                Method::DELETE,
                &format!("{ROLES}/{role_id}"),
                Some(&root_token),
                "",
            )
            .await?
            .status,
            StatusCode::FORBIDDEN
        );
    }
    let visible = call(
        &app,
        Method::GET,
        &format!("{ROLES}/{SUPERADMIN}"),
        Some(&root_token),
        "",
    )
    .await?;
    assert_eq!(visible.status, StatusCode::OK);
    assert_eq!(visible.body["data"]["name"], "superadmin");
    let root_list = call(&app, Method::GET, ROLES, Some(&root_token), "").await?;
    assert!(root_list.body["data"].as_array().is_some_and(|roles| {
        roles
            .iter()
            .any(|role| role["id"] == SUPERADMIN.to_string())
    }));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn permission_replacement_deduplicates_validates_and_checks_coverage(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let actor_role = actor_role(
        &pool,
        "role_limited_manager",
        &[
            ("roles", "view"),
            ("roles", "create"),
            ("roles", "update"),
            ("roles", "delete"),
        ],
    )
    .await?;
    account(
        &kit,
        &pool,
        "Limited Manager",
        "limited-manager@example.test",
        actor_role,
    )
    .await?;
    let token = login(&app, "limited-manager@example.test").await?;
    let (role_id, _) = create_role(&app, &token, "managed_role").await?;
    let view_id = permission_id(&pool, "roles", "view").await?;
    let reports_id = insert_permission(&pool, "reports", "view", "View reports").await?;

    let duplicated = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{role_id}/permissions"),
        Some(&token),
        &json!({"permission_ids": [view_id, view_id]}).to_string(),
    )
    .await?;
    assert_eq!(duplicated.status, StatusCode::OK);
    assert_eq!(
        duplicated.body["data"]["permissions"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        duplicated.body["data"]["permissions"][0]["id"],
        view_id.to_string()
    );

    let unknown_id = Uuid::now_v7();
    let unknown = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{role_id}/permissions"),
        Some(&token),
        &json!({"permission_ids": [view_id, unknown_id]}).to_string(),
    )
    .await?;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert!(has_error(&unknown.body, "permission_ids", "invalid_format"));

    let too_strong = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{role_id}/permissions"),
        Some(&token),
        &json!({"permission_ids": [reports_id]}).to_string(),
    )
    .await?;
    assert_eq!(too_strong.status, StatusCode::FORBIDDEN);
    let unchanged = call(
        &app,
        Method::GET,
        &format!("{ROLES}/{role_id}"),
        Some(&token),
        "",
    )
    .await?;
    assert_eq!(
        unchanged.body["data"]["permissions"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    let stronger_role = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, name, display_name) VALUES ($1, 'strong_role', 'Strong Role')",
    )
    .bind(stronger_role)
    .execute(&pool)
    .await?;
    common::grant_permission(&pool, stronger_role, reports_id).await?;
    for (method, suffix, body) in [
        (
            Method::PUT,
            "",
            r#"{"display_name":"No","description":null}"#.to_owned(),
        ),
        (
            Method::PUT,
            "/permissions",
            r#"{"permission_ids":[]}"#.to_owned(),
        ),
        (Method::DELETE, "", String::new()),
    ] {
        assert_eq!(
            call(
                &app,
                method,
                &format!("{ROLES}/{stronger_role}{suffix}"),
                Some(&token),
                &body,
            )
            .await?
            .status,
            StatusCode::FORBIDDEN
        );
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn project_permissions_are_listed_and_role_changes_apply_next_request(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    kit.create_superadmin(
        "Permission Root",
        "permission-root@example.test",
        "Strong@Pass9",
    )
    .await?;
    let root_token = login(&app, "permission-root@example.test").await?;
    let project_permission =
        insert_permission(&pool, "reports", "export", "Export reports").await?;
    let list = call(&app, Method::GET, PERMISSIONS, Some(&root_token), "").await?;
    assert_eq!(list.status, StatusCode::OK);
    assert!(list.body["data"].as_array().is_some_and(|permissions| {
        permissions.iter().any(|permission| {
            permission["id"] == project_permission.to_string()
                && permission["resource"] == "reports"
                && permission["action"] == "export"
                && permission["description"] == "Export reports"
        })
    }));

    let role_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, name, display_name) VALUES ($1, 'role_viewer', 'Role Viewer')",
    )
    .bind(role_id)
    .execute(&pool)
    .await?;
    let roles_view = permission_id(&pool, "roles", "view").await?;
    let role_permissions = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{role_id}/permissions"),
        Some(&root_token),
        &json!({"permission_ids": [roles_view, project_permission]}).to_string(),
    )
    .await?;
    assert_eq!(role_permissions.status, StatusCode::OK);
    assert_eq!(
        role_permissions.body["data"]["permissions"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        role_permissions.body["data"]["permissions"][0]["resource"],
        "reports"
    );
    assert_eq!(
        role_permissions.body["data"]["permissions"][1]["resource"],
        "roles"
    );

    account(
        &kit,
        &pool,
        "Permission Viewer",
        "permission-viewer@example.test",
        role_id,
    )
    .await?;
    let viewer_token = login(&app, "permission-viewer@example.test").await?;
    assert_eq!(
        call(&app, Method::GET, ROLES, Some(&viewer_token), "")
            .await?
            .status,
        StatusCode::OK
    );

    let revoked = call(
        &app,
        Method::PUT,
        &format!("{ROLES}/{role_id}/permissions"),
        Some(&root_token),
        r#"{"permission_ids":[]}"#,
    )
    .await?;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(
        call(&app, Method::GET, ROLES, Some(&viewer_token), "")
            .await?
            .status,
        StatusCode::FORBIDDEN
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_role_in_use_cannot_be_deleted_until_its_user_is_deleted(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    kit.create_superadmin("Delete Root", "delete-root@example.test", "Strong@Pass9")
        .await?;
    let token = login(&app, "delete-root@example.test").await?;
    let (role_id, _) = create_role(&app, &token, "temporary_role").await?;
    let user_id = account(
        &kit,
        &pool,
        "Temporary User",
        "temporary-user@example.test",
        role_id,
    )
    .await?;

    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("{ROLES}/{role_id}"),
            Some(&token),
            "",
        )
        .await?
        .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(
            &app,
            Method::DELETE,
            &format!("/api/users/{user_id}"),
            Some(&token),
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
            &format!("{ROLES}/{role_id}"),
            Some(&token),
            "",
        )
        .await?
        .status,
        StatusCode::OK
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn role_changes_recheck_actor_permission_after_waiting_for_the_lock(
    pool: PgPool,
) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    let actor_role = actor_role(&pool, "role_editor", &[("roles", "update")]).await?;
    let update_permission = permission_id(&pool, "roles", "update").await?;
    account(
        &kit,
        &pool,
        "Waiting Editor",
        "waiting-editor@example.test",
        actor_role,
    )
    .await?;
    let token = login(&app, "waiting-editor@example.test").await?;
    let target_role = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, name, display_name) VALUES ($1, 'waiting_target', 'Waiting Target')")
        .bind(target_role)
        .execute(&pool)
        .await?;

    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;
    let requests = [
        ("", r#"{"display_name":"Changed","description":null}"#),
        ("/permissions", r#"{"permission_ids":[]}"#),
    ]
    .map(|(suffix, body)| {
        let (app, token) = (app.clone(), token.clone());
        tokio::spawn(async move {
            let path = format!("{ROLES}/{target_role}{suffix}");
            call(&app, Method::PUT, &path, Some(&token), body).await
        })
    });
    wait_for_authorization_lock_waiters(&pool, 2).await?;
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2")
        .bind(actor_role)
        .bind(update_permission)
        .execute(&pool)
        .await?;
    lock.commit().await?;

    for request in requests {
        assert_eq!(request.await??.status, StatusCode::FORBIDDEN);
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn deleting_a_role_races_safely_with_assigning_it_to_a_user(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    kit.create_superadmin("Race Root", "race-root@example.test", "Strong@Pass9")
        .await?;
    let token = login(&app, "race-root@example.test").await?;
    let (role_id, _) = create_role(&app, &token, "race_target").await?;
    let user_id = account(&kit, &pool, "Race User", "race-user@example.test", USER).await?;

    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *lock)
        .await?;
    let mut requests = JoinSet::new();
    let assign_app = app.clone();
    let assign_token = token.clone();
    requests.spawn(async move {
        call(
            &assign_app,
            Method::PUT,
            &format!("/api/users/{user_id}"),
            Some(&assign_token),
            &json!({"name":"Race User","role_id":role_id}).to_string(),
        )
        .await
    });
    let delete_app = app.clone();
    let delete_token = token.clone();
    requests.spawn(async move {
        call(
            &delete_app,
            Method::DELETE,
            &format!("{ROLES}/{role_id}"),
            Some(&delete_token),
            "",
        )
        .await
    });
    wait_for_authorization_lock_waiters(&pool, 2).await?;
    lock.commit().await?;

    let mut statuses = Vec::with_capacity(2);
    while let Some(result) = requests.join_next().await {
        let reply = result??;
        if !matches!(
            reply.status,
            StatusCode::OK | StatusCode::CONFLICT | StatusCode::BAD_REQUEST
        ) {
            return Err(format!("unexpected race status: {}", reply.status).into());
        }
        statuses.push(reply.status);
    }
    assert_eq!(statuses.len(), 2);
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1
    );

    let role_exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM roles WHERE id = $1)")
        .bind(role_id)
        .fetch_one(&pool)
        .await?;
    let user_role: Uuid = sqlx::query_scalar("SELECT role_id FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
    assert_eq!(role_exists, user_role == role_id);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn unsupported_methods_remain_method_not_allowed(pool: PgPool) -> TestResult {
    let (kit, app) = context(pool.clone()).await?;
    account(&kit, &pool, "No Rights", "no-rights@example.test", USER).await?;
    let token = login(&app, "no-rights@example.test").await?;
    for path in ["/api/users", ROLES] {
        assert_eq!(
            call(&app, Method::PATCH, path, Some(&token), "{}")
                .await?
                .status,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
    Ok(())
}
