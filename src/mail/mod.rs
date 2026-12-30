use std::{error::Error, fmt, time::Duration};

use async_trait::async_trait;

mod queue;
mod smtp;

pub(crate) use queue::Jobs;
pub use smtp::{SmtpMailer, SmtpOptions, SmtpTls};

pub struct MailError(&'static str);

impl MailError {
    pub const fn new(reason: &'static str) -> Self {
        Self(reason)
    }
}

impl fmt::Debug for MailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MailError")
    }
}

impl fmt::Display for MailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "mail operation failed: {}", self.0)
    }
}

impl Error for MailError {}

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
