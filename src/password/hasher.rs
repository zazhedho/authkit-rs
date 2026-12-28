use std::sync::Arc;

use argon2::Argon2;
use argon2::password_hash::{
    Error as PasswordHashError, PasswordHasher, PasswordVerifier, phc::PasswordHash,
};
use tokio::sync::Semaphore;

use crate::http::error::Error;

const DUMMY_PASSWORD: &[u8] = b"authkit dummy password";
const DUMMY_SALT: &[u8] = b"authkit-dummy-salt";
const DUMMY_HASH_FALLBACK: &str = "$argon2id$v=19$m=19456,t=2,p=1$YXV0aGtpdC1kdW1teS1zYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Clone)]
pub(crate) struct Hasher {
    semaphore: Arc<Semaphore>,
    dummy_hash: Arc<str>,
}

impl Hasher {
    pub fn new(concurrent: usize) -> Self {
        let dummy_hash = Argon2::default()
            .hash_password_with_salt(DUMMY_PASSWORD, DUMMY_SALT)
            .map(|hash| hash.to_string())
            .unwrap_or_else(|_| DUMMY_HASH_FALLBACK.to_owned());
        Self {
            semaphore: Arc::new(Semaphore::new(concurrent.max(1))),
            dummy_hash: Arc::from(dummy_hash),
        }
    }

    pub async fn hash(&self, password: String) -> Result<String, Error> {
        run_limited(Arc::clone(&self.semaphore), move || {
            Argon2::default()
                .hash_password(password.as_bytes())
                .map(|hash| hash.to_string())
                .map_err(|_| internal_error("password hashing failed"))
        })
        .await
    }

    pub async fn verify(&self, password: String, hash: Option<String>) -> Result<bool, Error> {
        let user_exists = hash.is_some();
        let hash = hash.unwrap_or_else(|| self.dummy_hash.to_string());
        run_limited(Arc::clone(&self.semaphore), move || {
            let parsed = PasswordHash::new(&hash)
                .map_err(|_| internal_error("stored password hash is invalid"))?;
            match Argon2::default().verify_password(password.as_bytes(), &parsed) {
                Ok(()) => Ok(user_exists),
                Err(PasswordHashError::PasswordInvalid) => Ok(false),
                Err(_) => Err(internal_error("password verification failed")),
            }
        })
        .await
    }
}

async fn run_limited<T, F>(semaphore: Arc<Semaphore>, work: F) -> Result<T, Error>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, Error> + Send + 'static,
{
    let permit = semaphore
        .acquire_owned()
        .await
        .map_err(|_| internal_error("password hashing semaphore is closed"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| internal_error("password hashing task failed"))?
}

fn internal_error(message: &'static str) -> Error {
    Error::Internal(Box::new(std::io::Error::other(message)))
}

#[cfg(test)]
mod tests {
    use super::{DUMMY_HASH_FALLBACK, Hasher, run_limited};
    use argon2::password_hash::phc::PasswordHash;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Instant;

    #[test]
    fn dummy_hash_fallback_is_parseable() {
        assert!(PasswordHash::new(DUMMY_HASH_FALLBACK).is_ok());
    }

    #[tokio::test]
    async fn hashes_with_argon2id_and_verifies_passwords() {
        let hasher = Hasher::new(1);
        let password = "correct horse battery staple".to_owned();
        let first = hasher.hash(password.clone()).await;
        assert!(first.is_ok());
        let Ok(first) = first else { return };
        assert!(first.starts_with("$argon2id$"));

        let second = hasher.hash(password.clone()).await;
        assert!(second.is_ok());
        let Ok(second) = second else { return };
        assert_ne!(first, second);

        assert!(matches!(
            hasher.verify(password, Some(first.clone())).await,
            Ok(true)
        ));
        assert!(matches!(
            hasher
                .verify("wrong password".to_owned(), Some(first))
                .await,
            Ok(false)
        ));
    }

    #[tokio::test]
    async fn missing_hash_still_verifies_the_dummy_hash() {
        let hasher = Hasher::new(1);
        let password = "not the user's password".to_owned();
        let stored_hash = hasher.hash(password.clone()).await;
        assert!(stored_hash.is_ok());
        let Ok(stored_hash) = stored_hash else { return };

        let known_start = Instant::now();
        let known = hasher.verify(password.clone(), Some(stored_hash)).await;
        let known_elapsed = known_start.elapsed();
        assert!(matches!(known, Ok(true)));

        let missing_start = Instant::now();
        let missing = hasher.verify(password, None).await;
        let missing_elapsed = missing_start.elapsed();
        assert!(matches!(missing, Ok(false)));
        assert!(missing_elapsed >= known_elapsed / 2);
    }

    #[tokio::test]
    async fn malformed_stored_hash_is_an_internal_error() {
        let hasher = Hasher::new(1);
        assert!(matches!(
            hasher
                .verify("password".to_owned(), Some("not-a-hash".to_owned()))
                .await,
            Err(crate::http::error::Error::Internal(_))
        ));
    }

    #[tokio::test]
    async fn canceled_work_keeps_its_permit_until_blocking_work_finishes() {
        let hasher = Hasher::new(1);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let first = tokio::spawn(run_limited(hasher.semaphore.clone(), move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            Ok(())
        }));

        assert!(started_rx.await.is_ok());
        first.abort();
        assert_eq!(hasher.semaphore.available_permits(), 0);

        let second_started = Arc::new(AtomicBool::new(false));
        let second_signal = Arc::clone(&second_started);
        let second_hasher = hasher.clone();
        let second = tokio::spawn(async move {
            run_limited(second_hasher.semaphore.clone(), move || {
                second_signal.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await
        });

        assert!(release_tx.send(()).is_ok());
        assert!(matches!(second.await, Ok(Ok(()))));
        assert!(second_started.load(Ordering::SeqCst));
    }
}
