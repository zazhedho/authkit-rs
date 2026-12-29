use std::sync::Arc;

use axum::{Extension, Router, http::StatusCode, middleware, routing::post};
use serde::Deserialize;

use crate::{
    auth::LimitGroup,
    config::Registration,
    field::{FieldError, normalize_email, normalize_name},
    http::{
        error::{Error, error_chain},
        extract::Json,
        guard::Authenticator,
        response::{request_id, success, success_empty},
    },
    password::policy::check,
    role::USER,
    user::{NewUser, store as user_store},
};

use super::handler::ProfileReply;
use crate::auth::auth_limit;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailInput {
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterInput {
    name: String,
    email: String,
    password: String,
    otp: Option<String>,
}

pub(crate) fn routes(registration: Registration) -> Router {
    let register = Router::new().route(
        "/auth/register",
        post(register_user).route_layer(middleware::from_fn_with_state(
            LimitGroup::Register,
            auth_limit,
        )),
    );
    match registration {
        Registration::Closed => Router::new(),
        Registration::Open => register,
        Registration::OpenWithOtp => register.route(
            "/auth/register/otp",
            post(send_otp).route_layer(middleware::from_fn_with_state(
                LimitGroup::Register,
                auth_limit,
            )),
        ),
    }
}

async fn send_otp(
    Extension(auth): Extension<Arc<Authenticator>>,
    Json(input): Json<EmailInput>,
) -> Result<axum::response::Response, Error> {
    let email = normalize_email(&input.email).map_err(|error| Error::Invalid(vec![error]))?;
    let log_id = request_id();
    let pool = auth.pool.clone();
    let otp = auth.otp.clone();
    let limiter = auth.limiter.clone();
    let mailer = auth.mailer.clone();
    let ttl = auth.otp_ttl;
    let cooldown = auth.resend_cooldown;
    if !auth.jobs.spawn(async move {
        let existing = match user_store::credentials(&pool, &email).await {
            Ok(existing) => existing,
            Err(error) => {
                let error = Error::from(error);
                tracing::warn!(
                    log_id = %log_id,
                    error = %error_chain(&error),
                    "registration email job failed"
                );
                return;
            }
        };
        if existing.is_some() {
            return;
        }
        let code = match crate::otp::Otp::generate_code() {
            Ok(code) => code,
            Err(error) => {
                tracing::warn!(
                    log_id = %log_id,
                    error = %error_chain(&error),
                    "registration email job failed"
                );
                return;
            }
        };
        let code_hash = match otp.hash(&email, &code) {
            Ok(hash) => hash,
            Err(error) => {
                tracing::warn!(
                    log_id = %log_id,
                    error = %error_chain(&error),
                    "registration email job failed"
                );
                return;
            }
        };
        let key = limiter.otp_key(&email);
        match limiter
            .reserve_send("register", &email, &key, &code_hash, ttl, cooldown)
            .await
        {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(
                    log_id = %log_id,
                    error = %error_chain(&error),
                    "registration email job failed"
                );
                return;
            }
        }
        if let Some(mailer) = mailer
            && let Err(error) = mailer.send_otp(&email, &code, ttl).await
        {
            tracing::warn!(
                log_id = %log_id,
                reason = %error,
                "registration email job failed"
            );
        }
    }) {
        tracing::warn!(log_id = %log_id, "registration email job was not queued");
    }
    Ok(success_empty())
}

async fn register_user(
    Extension(auth): Extension<Arc<Authenticator>>,
    Json(input): Json<RegisterInput>,
) -> Result<axum::response::Response, Error> {
    let name = normalize_name(&input.name).map_err(|error| Error::Invalid(vec![error]))?;
    let email = normalize_email(&input.email).map_err(|error| Error::Invalid(vec![error]))?;
    check("password", &input.password, &name, &email)
        .map_err(|error| Error::Invalid(vec![error]))?;

    let code = if auth.registration == Registration::OpenWithOtp {
        let Some(code) = input.otp.as_deref() else {
            return Err(Error::Invalid(vec![FieldError::invalid_format(
                "otp",
                "must be six digits",
            )]));
        };
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::Invalid(vec![FieldError::invalid_format(
                "otp",
                "must be six digits",
            )]));
        }
        Some(code)
    } else {
        None
    };

    if let Some(code) = code
        && !auth.otp.consume(&auth.limiter, &email, code).await?
    {
        return Err(Error::Invalid(vec![FieldError {
            field: "otp",
            code: "invalid_otp",
            message: "otp is invalid".to_owned(),
        }]));
    }

    let password_hash = auth.hasher.hash(input.password).await?;
    let user_id = user_store::insert(
        &auth.pool,
        &NewUser {
            name,
            email: email.clone(),
            password_hash,
            role_id: USER,
        },
    )
    .await?;
    let identity = user_store::identity(&auth.pool, user_id)
        .await?
        .ok_or_else(|| {
            Error::Internal(Box::new(std::io::Error::other(
                "registered user could not be loaded",
            )))
        })?;
    tracing::info!(
        log_id = %request_id(),
        user_id = %user_id,
        "account registered"
    );
    Ok(success(StatusCode::CREATED, ProfileReply::from(identity)))
}
