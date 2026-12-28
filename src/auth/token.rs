use std::{
    error::Error as StdError,
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{config::Config, http::error::Error};

#[derive(Serialize, Deserialize)]
pub(crate) struct Claims {
    pub iss: String,
    pub aud: String,
    pub sub: Uuid,
    pub sid: Uuid,
    pub ver: i64,
    pub iat: i64,
    pub exp: i64,
}

pub(crate) struct Tokens {
    app_name: String,
    jwt_secret: String,
    access_ttl: Duration,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl Tokens {
    pub(crate) fn new(config: &Config) -> Result<Self, Error> {
        let encoding_key = EncodingKey::from_secret(config.jwt_secret.as_bytes())
            .map_err(|error| Error::Internal(Box::new(error)))?;
        let decoding_key = DecodingKey::from_secret(config.jwt_secret.as_bytes())
            .map_err(|error| Error::Internal(Box::new(error)))?;

        Ok(Self {
            app_name: config.app_name.clone(),
            jwt_secret: config.jwt_secret.clone(),
            access_ttl: config.access_ttl,
            encoding_key,
            decoding_key,
        })
    }

    pub(crate) fn sign(&self, user: Uuid, sid: Uuid, ver: i64) -> Result<String, Error> {
        let iat = unix_seconds().map_err(internal)?;
        let ttl = i64::try_from(self.access_ttl.as_secs())
            .map_err(|_| internal(std::io::Error::other("access token lifetime is too large")))?;
        let exp = iat
            .checked_add(ttl)
            .ok_or_else(|| internal(std::io::Error::other("access token expiry is too large")))?;
        let claims = Claims {
            iss: self.app_name.clone(),
            aud: self.app_name.clone(),
            sub: user,
            sid,
            ver,
            iat,
            exp,
        };

        encode(&Header::new(Algorithm::HS256), &claims, &self.encoding_key).map_err(internal)
    }

    pub(crate) fn verify(&self, token: &str) -> Option<Claims> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.algorithms = vec![Algorithm::HS256];
        validation.leeway = 0;
        validation.set_issuer(&[&self.app_name]);
        validation.set_audience(&[&self.app_name]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        let claims = decode::<Claims>(token, &self.decoding_key, &validation)
            .ok()?
            .claims;
        (claims.exp > unix_seconds().ok()?
            && claims.iss == self.app_name
            && claims.aud == self.app_name)
            .then_some(claims)
    }

    pub(crate) fn otp_key(&self) -> [u8; 32] {
        hmac_sha256(self.jwt_secret.as_bytes(), b"authkit otp v1")
    }
}

pub(crate) struct RefreshToken {
    pub sid: Uuid,
    secret: [u8; 32],
}

impl RefreshToken {
    pub(crate) fn from_secret(sid: Uuid, secret: [u8; 32]) -> Self {
        Self { sid, secret }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        let (encoded_sid, encoded_secret) = value.split_once('.')?;
        let sid = Uuid::parse_str(encoded_sid).ok()?;
        if sid.to_string() != encoded_sid {
            return None;
        }
        let decoded_secret = URL_SAFE_NO_PAD.decode(encoded_secret).ok()?;
        if URL_SAFE_NO_PAD.encode(&decoded_secret) != encoded_secret {
            return None;
        }
        let secret = <[u8; 32]>::try_from(decoded_secret.as_slice()).ok()?;

        Some(Self { sid, secret })
    }

    pub(crate) fn hash(&self) -> String {
        hex_digest(Sha256::digest(self.to_string().as_bytes()))
    }
}

impl Clone for RefreshToken {
    fn clone(&self) -> Self {
        Self {
            sid: self.sid,
            secret: self.secret,
        }
    }
}

impl fmt::Display for RefreshToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.sid.to_string())?;
        formatter.write_str(".")?;
        formatter.write_str(&URL_SAFE_NO_PAD.encode(self.secret))
    }
}

fn unix_seconds() -> Result<i64, std::io::Error> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(std::io::Error::other)?
        .as_secs();
    i64::try_from(seconds).map_err(std::io::Error::other)
}

fn internal(error: impl StdError + Send + Sync + 'static) -> Error {
    Error::Internal(Box::new(error))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut normalized = [0u8; 64];
    if key.len() > normalized.len() {
        let digest = Sha256::digest(key);
        normalized[..digest.len()].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for (index, byte) in normalized.iter().enumerate() {
        inner_pad[index] ^= *byte;
        outer_pad[index] ^= *byte;
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{Claims, RefreshToken, Tokens, hmac_sha256};
    use crate::config::Config;

    const SECRET: &str = "test-jwt-secret-long-enough-for-unit-tests";
    const APP: &str = "authkit-token-test";

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| i64::try_from(duration.as_secs()).unwrap_or_default())
            .unwrap_or_default()
    }

    fn token(claims: &Value, algorithm: Algorithm, secret: &str) -> String {
        let Ok(key) = EncodingKey::from_secret(secret.as_bytes()) else {
            return String::new();
        };
        encode(&Header::new(algorithm), claims, &key).unwrap_or_default()
    }

    fn claims(exp: i64) -> Value {
        json!({
            "iss": APP,
            "aud": APP,
            "sub": Uuid::from_u128(1).to_string(),
            "sid": Uuid::from_u128(2).to_string(),
            "ver": 4,
            "iat": now(),
            "exp": exp,
        })
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn tokens_sign_and_verify_all_claims_and_derive_the_otp_key() {
        let tokens = Tokens::new(&Config::new(APP, SECRET)).ok();
        assert!(tokens.is_some());
        let Some(tokens) = tokens else { return };
        let user = Uuid::from_u128(1);
        let sid = Uuid::from_u128(2);
        let signed = tokens.sign(user, sid, 4).unwrap_or_default();
        let decoded = tokens.verify(&signed);

        assert!(!signed.is_empty());
        assert!(decoded.is_some());
        if let Some(Claims {
            iss,
            aud,
            sub,
            sid: actual_sid,
            ver,
            iat,
            exp,
        }) = decoded
        {
            assert_eq!(iss, APP);
            assert_eq!(aud, APP);
            assert_eq!(sub, user);
            assert_eq!(actual_sid, sid);
            assert_eq!(ver, 4);
            assert!(iat > 0);
            assert!(exp > iat);
        }

        assert_eq!(
            hex(&tokens.otp_key()),
            "bac9d6662855c38186d4d45780f794f487dac90e58e8a9897c1c7f4863e0bfc1"
        );
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], &[0xdd; 50])),
            "124c7d2385aa1743aaad12204e3464f06305fd1a6d291250fa564dceffab0c8a"
        );
    }

    #[test]
    fn verify_rejects_wrong_secret_issuer_audience_and_expired_tokens() {
        let tokens = Tokens::new(&Config::new(APP, SECRET)).ok();
        let wrong_secret = Tokens::new(&Config::new(APP, "another-secret")).ok();
        assert!(tokens.is_some() && wrong_secret.is_some());
        let (Some(tokens), Some(wrong_secret)) = (tokens, wrong_secret) else {
            return;
        };
        let current = now();
        let valid = token(&claims(current + 60), Algorithm::HS256, SECRET);
        let wrong_issuer = token(
            &json!({ "iss": "other", "aud": APP, "sub": "00000000-0000-0000-0000-000000000001", "sid": "00000000-0000-0000-0000-000000000002", "ver": 1, "iat": current, "exp": current + 60 }),
            Algorithm::HS256,
            SECRET,
        );
        let wrong_audience = token(
            &json!({ "iss": APP, "aud": "other", "sub": "00000000-0000-0000-0000-000000000001", "sid": "00000000-0000-0000-0000-000000000002", "ver": 1, "iat": current, "exp": current + 60 }),
            Algorithm::HS256,
            SECRET,
        );
        let expired = token(&claims(current - 1), Algorithm::HS256, SECRET);
        let expires_now = token(&claims(current), Algorithm::HS256, SECRET);

        assert!(tokens.verify(&valid).is_some());
        assert!(wrong_secret.verify(&valid).is_none());
        assert!(tokens.verify(&wrong_issuer).is_none());
        assert!(tokens.verify(&wrong_audience).is_none());
        assert!(tokens.verify(&expired).is_none());
        assert!(tokens.verify(&expires_now).is_none());
    }

    #[test]
    fn verify_rejects_every_missing_claim_unsupported_algorithms_and_random_text() {
        let tokens = Tokens::new(&Config::new(APP, SECRET)).ok();
        assert!(tokens.is_some());
        let Some(tokens) = tokens else { return };
        let current = now();
        let base = claims(current + 60);

        for claim in ["iss", "aud", "sub", "sid", "ver", "iat", "exp"] {
            let mut missing = base.clone();
            if let Value::Object(object) = &mut missing {
                object.remove(claim);
            }
            let encoded = token(&missing, Algorithm::HS256, SECRET);
            assert!(!encoded.is_empty());
            assert!(
                tokens.verify(&encoded).is_none(),
                "{claim} must be required"
            );
        }

        let claims = claims(current + 60);
        let hs512 = token(&claims, Algorithm::HS512, SECRET);
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap_or_default());
        let none = format!("{header}.{payload}.");

        assert!(tokens.verify(&hs512).is_none());
        assert!(tokens.verify(&none).is_none());
        assert!(tokens.verify("random text").is_none());
        assert!(tokens.verify("a.b.c").is_none());
    }

    #[test]
    fn refresh_token_parser_accepts_only_canonical_uuid_and_unpadded_32_byte_secret() {
        let sid = Uuid::from_u128(7);
        let refresh = RefreshToken {
            sid,
            secret: [0x5a; 32],
        };
        let encoded = refresh.to_string();
        let parsed = RefreshToken::parse(&encoded);

        assert!(parsed.is_some());
        if let Some(parsed) = parsed {
            assert_eq!(parsed.sid, sid);
            assert_eq!(parsed.to_string(), encoded);
        }

        let raw = [0u8; 32];
        let valid_secret = URL_SAFE_NO_PAD.encode(raw);
        let padded = base64::engine::general_purpose::URL_SAFE.encode(raw);
        let short = URL_SAFE_NO_PAD.encode([0u8; 31]);
        for invalid in [
            format!("{sid}.{padded}"),
            format!("{sid}.{short}"),
            format!("{sid}.{valid_secret}."),
            format!("{sid}."),
            format!("not-a-uuid.{valid_secret}"),
            format!("{}.{}", sid.simple(), valid_secret),
            format!("{sid}.{valid_secret}="),
        ] {
            assert!(RefreshToken::parse(&invalid).is_none(), "{invalid}");
        }
    }
}
