use std::sync::Arc;

use axum::{Extension, Router, middleware, routing::post};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    auth::LimitGroup,
    field::{FieldError, normalize_email},
    http::{
        error::{Error, error_chain},
        extract::Json,
        guard::Authenticator,
        response::{request_id, success_empty},
    },
    user::store as user_store,
};

use super::policy::check;
use crate::auth::auth_limit;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailInput {
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetInput {
    token: Option<String>,
    password: String,
}

pub(crate) fn routes(with_mailer: bool) -> Router {
    if !with_mailer {
        return Router::new();
    }
    Router::new()
        .route(
            "/auth/password/forgot",
            post(forgot).route_layer(middleware::from_fn_with_state(LimitGroup::Auth, auth_limit)),
        )
        .route(
            "/auth/password/reset",
            post(reset).route_layer(middleware::from_fn_with_state(LimitGroup::Auth, auth_limit)),
        )
}

async fn forgot(
    Extension(auth): Extension<Arc<Authenticator>>,
    Json(input): Json<EmailInput>,
) -> Result<axum::response::Response, Error> {
    let email = normalize_email(&input.email).map_err(|error| Error::Invalid(vec![error]))?;
    let log_id = request_id();
    let Some(mailer) = auth.mailer.clone() else {
        return Ok(success_empty());
    };
    let Some(url) = auth.password_reset_url.clone() else {
        tracing::warn!(log_id = %log_id, "password reset email job failed");
        return Ok(success_empty());
    };
    let pool = auth.pool.clone();
    let limiter = auth.limiter.clone();
    let ttl = auth.reset_ttl;
    let cooldown = auth.resend_cooldown;
    if !auth.jobs.spawn(async move {
        let credentials = match user_store::credentials(&pool, &email).await {
            Ok(Some(credentials)) => credentials,
            Ok(None) => return,
            Err(error) => {
                let error = Error::from(error);
                tracing::warn!(
                    log_id = %log_id,
                    error = %error_chain(&error),
                    "password reset email job failed"
                );
                return;
            }
        };
        let token = match random_token() {
            Ok(token) => token,
            Err(error) => {
                tracing::warn!(
                    log_id = %log_id,
                    user_id = %credentials.user_id,
                    error = %error_chain(&error),
                    "password reset email job failed"
                );
                return;
            }
        };
        let token_hash = digest(token.as_bytes());
        let key = limiter.reset_key(&token_hash);
        let data = format!("{}:{}", credentials.user_id, credentials.auth_version);
        match limiter
            .reserve_send("password", &email, &key, &data, ttl, cooldown)
            .await
        {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(
                    log_id = %log_id,
                    user_id = %credentials.user_id,
                    error = %error_chain(&error),
                    "password reset email job failed"
                );
                return;
            }
        }
        let link = reset_link(&url, &token);
        if let Err(error) = mailer.send_password_reset(&email, &link, ttl).await {
            tracing::warn!(
                log_id = %log_id,
                user_id = %credentials.user_id,
                reason = %error,
                "password reset email job failed"
            );
        }
    }) {
        tracing::warn!(log_id = %log_id, "password reset email job was not queued");
    }
    Ok(success_empty())
}

async fn reset(
    Extension(auth): Extension<Arc<Authenticator>>,
    Json(input): Json<ResetInput>,
) -> Result<axum::response::Response, Error> {
    let Some(token) = input.token else {
        return Err(invalid_token());
    };
    let key = auth.limiter.reset_key(&digest(token.as_bytes()));
    let Some(record) = auth.limiter.get(&key).await? else {
        return Err(invalid_token());
    };
    let Some((user_id, version)) = parse_record(&record) else {
        return Err(invalid_token());
    };
    let Some(credentials) = user_store::credentials_by_id(&auth.pool, user_id).await? else {
        return Err(invalid_token());
    };
    if credentials.auth_version != version {
        return Err(invalid_token());
    }
    check(
        "password",
        &input.password,
        &credentials.name,
        &credentials.email,
    )
    .map_err(|error| Error::Invalid(vec![error]))?;
    if auth
        .hasher
        .verify(
            input.password.clone(),
            Some(credentials.password_hash.clone()),
        )
        .await?
    {
        return Err(Error::Invalid(vec![FieldError::invalid_format(
            "password",
            "must differ from the current password",
        )]));
    }
    if auth.limiter.get_del(&key).await?.as_deref() != Some(&record) {
        return Err(invalid_token());
    }
    let password_hash = auth.hasher.hash(input.password).await?;
    if user_store::set_password(&auth.pool, user_id, version, &password_hash)
        .await?
        .is_none()
    {
        return Err(invalid_token());
    }
    tracing::info!(
        log_id = %request_id(),
        user_id = %user_id,
        "password reset"
    );
    auth.sessions.delete_all(user_id, None).await?;
    auth.limiter.clear(None, Some(&credentials.email)).await?;
    Ok(success_empty())
}

fn random_token() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| Error::Internal(Box::new(error)))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn digest(token: &[u8]) -> String {
    Sha256::digest(token)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn reset_link(url: &str, token: &str) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}token={token}")
}

fn parse_record(value: &str) -> Option<(Uuid, i64)> {
    let (user_id, version) = value.split_once(':')?;
    let user_id = Uuid::parse_str(user_id).ok()?;
    let version = version.parse::<i64>().ok()?;
    (version >= 0).then_some((user_id, version))
}

fn invalid_token() -> Error {
    Error::Invalid(vec![FieldError {
        field: "token",
        code: "invalid_token",
        message: "token is invalid".to_owned(),
    }])
}

#[cfg(test)]
mod tests {
    use super::{parse_record, reset_link};

    #[test]
    fn reset_links_append_token_and_records_require_valid_identity_and_version() {
        assert_eq!(
            reset_link("https://example.test/reset", "opaque"),
            "https://example.test/reset?token=opaque"
        );
        assert_eq!(
            reset_link("https://example.test/reset?from=mail", "opaque"),
            "https://example.test/reset?from=mail&token=opaque"
        );
        assert!(parse_record("01900000-0000-7000-8000-000000000001:2").is_some());
        assert!(parse_record("not-a-user:2").is_none());
        assert!(parse_record("01900000-0000-7000-8000-000000000001:-1").is_none());
    }
}
