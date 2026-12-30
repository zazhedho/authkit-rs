use std::collections::BTreeSet;

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::scope::Scope,
    http::error::Error,
    role::SUPERADMIN,
    user::{Identity, store},
};

const AUTHORIZATION_LOCK_ID: i64 = 0x617574686b6974;

pub(crate) fn has(
    role_id: Uuid,
    permissions: &BTreeSet<String>,
    resource: &str,
    action: &str,
) -> bool {
    role_id == SUPERADMIN || permissions.contains(&format!("{resource}:{action}"))
}

pub(crate) fn covers(actor: &Identity, role_id: Uuid, role_permissions: &BTreeSet<String>) -> bool {
    if role_id == SUPERADMIN {
        actor.role_id == SUPERADMIN
    } else {
        actor.role_id == SUPERADMIN || role_permissions.is_subset(&actor.permissions)
    }
}

pub(crate) fn visible(actor_role_id: Uuid, target_role_id: Uuid) -> bool {
    target_role_id != SUPERADMIN || actor_role_id == SUPERADMIN
}

pub(crate) async fn begin(
    pool: &PgPool,
    actor: &Scope,
) -> Result<(Transaction<'static, Postgres>, Identity), Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORIZATION_LOCK_ID)
        .execute(&mut *transaction)
        .await?;
    let identity = store::identity(&mut *transaction, actor.user_id)
        .await?
        .filter(|identity| identity.auth_version == actor.auth_version)
        .ok_or(Error::Unauthorized)?;
    Ok((transaction, identity))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use uuid::Uuid;

    use super::covers;
    use crate::{
        role::{ADMIN, SUPERADMIN, USER},
        user::Identity,
    };

    fn identity(role_id: Uuid, role: &str, permissions: &[&str]) -> Identity {
        Identity {
            user_id: Uuid::from_u128(1),
            name: "Test User".to_owned(),
            email: "test@example.test".to_owned(),
            auth_version: 0,
            role_id,
            role: role.to_owned(),
            permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    #[test]
    fn covers_requires_the_candidate_permissions_and_superadmin_role_id() {
        let admin = identity(ADMIN, "admin", &["users:list", "users:view"]);
        let impostor = identity(USER, "superadmin", &["users:list", "users:view"]);
        let superadmin = identity(SUPERADMIN, "anything", &[]);
        let same = BTreeSet::from(["users:list".to_owned(), "users:view".to_owned()]);
        let subset = BTreeSet::from(["users:view".to_owned()]);
        let greater = BTreeSet::from([
            "users:list".to_owned(),
            "users:view".to_owned(),
            "users:update".to_owned(),
        ]);
        let empty = BTreeSet::new();

        for (actor, role_id, permissions, expected) in [
            (&admin, USER, &same, true),
            (&admin, USER, &subset, true),
            (&admin, USER, &greater, false),
            (&admin, SUPERADMIN, &empty, false),
            (&impostor, SUPERADMIN, &empty, false),
            (&superadmin, USER, &greater, true),
        ] {
            assert_eq!(covers(actor, role_id, permissions), expected);
        }
    }
}
