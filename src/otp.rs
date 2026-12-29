use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::{http::error::Error, limit::Limiter};

const CODE_SPACE: u64 = 1_000_000;
const SAMPLE_SPACE: u64 = u32::MAX as u64 + 1;
const ACCEPTED_SAMPLES: u64 = SAMPLE_SPACE - SAMPLE_SPACE % CODE_SPACE;

#[derive(Clone)]
pub(crate) struct Otp {
    key: [u8; 32],
}

impl Otp {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub(crate) fn hash(&self, email: &str, code: &str) -> Result<String, Error> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)
            .map_err(|error| Error::Internal(Box::new(error)))?;
        mac.update(b"register\0");
        mac.update(email.as_bytes());
        mac.update(b"\0");
        mac.update(code.as_bytes());
        Ok(mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    pub(crate) async fn consume(
        &self,
        limiter: &Limiter,
        email: &str,
        code: &str,
    ) -> Result<bool, Error> {
        limiter.consume_otp(email, &self.hash(email, code)?).await
    }

    pub(crate) fn generate_code() -> Result<String, Error> {
        loop {
            let mut bytes = [0u8; 4];
            getrandom::fill(&mut bytes).map_err(|error| Error::Internal(Box::new(error)))?;
            if let Some(code) = code_from_sample(u32::from_le_bytes(bytes)) {
                return Ok(code);
            }
        }
    }
}

fn code_from_sample(sample: u32) -> Option<String> {
    let sample = u64::from(sample);
    (sample < ACCEPTED_SAMPLES).then(|| format!("{:06}", sample % CODE_SPACE))
}

#[cfg(test)]
mod tests {
    use super::{ACCEPTED_SAMPLES, Otp, code_from_sample};

    #[test]
    fn otp_samples_are_unbiased_and_format_six_ascii_digits() {
        assert_eq!(code_from_sample(0).as_deref(), Some("000000"));
        assert_eq!(code_from_sample(999_999).as_deref(), Some("999999"));
        assert_eq!(
            code_from_sample((ACCEPTED_SAMPLES - 1) as u32).as_deref(),
            Some("999999")
        );
        assert!(code_from_sample(ACCEPTED_SAMPLES as u32).is_none());

        let code = Otp::generate_code().unwrap_or_default();
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn otp_hash_binds_code_to_normalized_email() {
        let otp = Otp::new([7; 32]);
        let first = otp.hash("one@example.test", "123456");
        let second = otp.hash("two@example.test", "123456");
        let third = otp.hash("one@example.test", "654321");
        assert!(first.is_ok());
        assert_ne!(first.as_ref().ok(), second.as_ref().ok());
        assert_ne!(first.as_ref().ok(), third.as_ref().ok());
    }
}
