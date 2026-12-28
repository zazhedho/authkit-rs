use std::{error::Error, fmt, time::Duration};

use async_trait::async_trait;

pub struct MailError(Box<dyn Error + Send + Sync + 'static>);

impl MailError {
    pub fn new(error: impl Error + Send + Sync + 'static) -> Self {
        Self(Box::new(error))
    }
}

impl fmt::Debug for MailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MailError")
    }
}

impl fmt::Display for MailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("mail operation failed")
    }
}

impl Error for MailError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.0)
    }
}

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send_otp(&self, to: &str, code: &str, ttl: Duration) -> Result<(), MailError>;
    async fn send_password_reset(
        &self,
        to: &str,
        link: &str,
        ttl: Duration,
    ) -> Result<(), MailError>;
}
