use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use axum::http::{
    HeaderMap, HeaderValue, Uri,
    header::{COOKIE, ORIGIN},
};

use crate::{auth::token::RefreshToken, http::error::Error};

pub(crate) struct Web {
    origin: HeaderValue,
    secure: bool,
    max_age: Duration,
}

impl Web {
    pub(crate) fn new(origin: &str, max_age: Duration) -> Option<Self> {
        let (scheme, raw_authority) = origin.split_once("://")?;
        let (secure, default_port) = match scheme {
            "https" => (true, 443),
            "http" => (false, 80),
            _ => return None,
        };
        let uri = origin.parse::<Uri>().ok()?;
        let authority = uri.authority()?;
        if authority.as_str() != raw_authority {
            return None;
        }

        let host = authority.host();
        if (secure && !valid_host(host)) || (!secure && host != "localhost") {
            return None;
        }
        let suffix = raw_authority.strip_prefix(host)?;
        if !suffix.is_empty() {
            let port_text = suffix.strip_prefix(':')?;
            let port = port_text.parse::<u16>().ok()?;
            if port == 0 || port == default_port || port_text != port.to_string() {
                return None;
            }
        }

        Some(Self {
            origin: HeaderValue::from_str(origin).ok()?,
            secure,
            max_age,
        })
    }

    pub(crate) fn cookie_name(&self) -> &'static str {
        if self.secure {
            "__Host-authkit"
        } else {
            "authkit"
        }
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "used by web login"))]
    pub(crate) fn set_cookie(&self, token: &RefreshToken) -> Result<HeaderValue, Error> {
        let secure = if self.secure { "; Secure" } else { "" };
        let mut value = HeaderValue::from_str(&format!(
            "{}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{secure}",
            self.cookie_name(),
            self.max_age.as_secs()
        ))
        .map_err(|error| Error::Internal(Box::new(error)))?;
        value.set_sensitive(true);
        Ok(value)
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "used by web login"))]
    pub(crate) fn clear_cookie(&self) -> HeaderValue {
        HeaderValue::from_static(if self.secure {
            "__Host-authkit=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"
        } else {
            "authkit=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
        })
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "used by web login"))]
    pub(crate) fn token(&self, headers: &HeaderMap) -> Option<RefreshToken> {
        let mut value = None;
        let cookie_name = self.cookie_name().as_bytes();
        for header in headers.get_all(COOKIE) {
            for pair in header.as_bytes().split(|&byte| byte == b';') {
                let mut parts = pair.trim_ascii().splitn(2, |&byte| byte == b'=');
                if let (Some(name), Some(candidate)) = (parts.next(), parts.next())
                    && name.trim_ascii_end() == cookie_name
                {
                    if value.is_some() {
                        return None;
                    }
                    value = Some(candidate);
                }
            }
        }
        RefreshToken::parse(std::str::from_utf8(value?).ok()?)
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "used by web login"))]
    pub(crate) fn same_origin(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(ORIGIN).iter();
        origins.next() == Some(&self.origin) && origins.next().is_none()
    }
}

fn valid_host(host: &str) -> bool {
    if let Some(literal) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        return literal.parse::<Ipv6Addr>().is_ok_and(|ip| {
            if ip.to_ipv4_mapped().is_some() {
                let [.., high, low] = ip.segments();
                literal == format!("::ffff:{high:x}:{low:x}")
            } else {
                literal == ip.to_string()
            }
        });
    }
    let domain = host.strip_suffix('.').unwrap_or(host);
    let last = domain.rsplit('.').next().unwrap_or_default();
    if last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return host.parse::<Ipv4Addr>().is_ok();
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::http::{
        HeaderMap, HeaderValue,
        header::{COOKIE, ORIGIN},
    };
    use uuid::Uuid;

    use super::Web;
    use crate::auth::token::RefreshToken;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const HTTPS: &str = "https://keelwatch.imyourz.com";
    const LOCAL: &str = "http://localhost:8090";
    const TTL: Duration = Duration::from_secs(2_592_000);

    fn token() -> RefreshToken {
        RefreshToken::from_secret(Uuid::nil(), [7; 32])
    }

    #[test]
    fn web_origin_accepts_only_a_bare_origin() {
        for origin in [
            HTTPS,
            "https://a.test:8443",
            "https://app_preview.a.test",
            "http://localhost",
            LOCAL,
            "https://127.0.0.1",
            "https://[::1]",
            "https://[::ffff:c000:201]",
        ] {
            assert!(Web::new(origin, TTL).is_some(), "{origin}");
        }
        for origin in [
            "",
            "null",
            "http://a.test",
            "http://127.0.0.1:8090",
            "https://a.test/",
            "https://a.test/x",
            "https://a.test:443",
            "http://localhost:80",
            "https://A.test",
            "https://u@a.test",
            "https://a.test?x",
            "https://*.a.test",
            "https://a.test:0",
            "https://a.test:99999",
            "https://a.test:08443",
            "https://a.test#x",
            "https://a.test:",
            "http://localhost.",
            "https://127.1",
            "https://[0:0:0:0:0:0:0:1]",
            "https://[::ffff:192.0.2.1]",
        ] {
            assert!(Web::new(origin, TTL).is_none(), "{origin}");
        }
    }

    #[test]
    fn cookie_is_host_bound_and_persistent() -> TestResult {
        let web = Web::new(HTTPS, TTL).ok_or("valid HTTPS origin rejected")?;
        let token = token();
        let cookie = web.set_cookie(&token).ok().ok_or("cookie build failed")?;
        assert!(cookie.is_sensitive());
        assert_eq!(
            cookie,
            format!(
                "__Host-authkit={token}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Strict; Secure"
            )
        );
        Ok(())
    }

    #[test]
    fn localhost_cookie_works_without_tls() -> TestResult {
        let web = Web::new(LOCAL, TTL).ok_or("valid localhost origin rejected")?;
        let token = token();
        let cookie = web.set_cookie(&token).ok().ok_or("cookie build failed")?;
        assert!(cookie.is_sensitive());
        assert_eq!(
            cookie,
            format!("authkit={token}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Strict")
        );
        Ok(())
    }

    #[test]
    fn clear_cookie_expires_it() -> TestResult {
        let web = Web::new(HTTPS, TTL).ok_or("valid HTTPS origin rejected")?;
        assert_eq!(
            web.clear_cookie(),
            "__Host-authkit=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"
        );
        let web = Web::new(LOCAL, TTL).ok_or("valid localhost origin rejected")?;
        assert_eq!(
            web.clear_cookie(),
            "authkit=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
        );
        Ok(())
    }

    #[test]
    fn cookie_is_read_among_others_and_duplicates_are_refused() -> TestResult {
        let web = Web::new(HTTPS, TTL).ok_or("valid HTTPS origin rejected")?;
        let token = token().to_string();
        let cookie = |value: String| HeaderValue::from_str(&value);
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, cookie(format!("a=1; __Host-authkit={token}; b=2"))?);
        assert_eq!(
            web.token(&headers).map(|value| value.to_string()),
            Some(token.clone())
        );

        headers.insert(
            COOKIE,
            cookie(format!("__Host-authkit={token}; __Host-authkit={token}"))?,
        );
        assert!(web.token(&headers).is_none());

        headers.insert(COOKIE, cookie(format!("__Host-authkit={token}"))?);
        headers.append(COOKIE, cookie(format!("__Host-authkit={token}"))?);
        assert!(web.token(&headers).is_none());

        headers.insert(
            COOKIE,
            cookie(format!("__Host-authkit={token}; __Host-authkit="))?,
        );
        assert!(web.token(&headers).is_none());

        headers.insert(COOKIE, cookie(format!("authkit={token}"))?);
        assert!(web.token(&headers).is_none());
        let local = Web::new(LOCAL, TTL).ok_or("valid localhost origin rejected")?;
        assert_eq!(
            local.token(&headers).map(|value| value.to_string()),
            Some(token)
        );
        Ok(())
    }

    #[test]
    fn unreadable_foreign_cookies_do_not_hide_the_session() -> TestResult {
        let web = Web::new(HTTPS, TTL).ok_or("valid HTTPS origin rejected")?;
        let token = token().to_string();
        let mut headers = HeaderMap::new();
        let mut mixed = b"foreign=\xff; ".to_vec();
        mixed.extend_from_slice(format!("__Host-authkit={token}").as_bytes());
        headers.insert(COOKIE, HeaderValue::from_bytes(&mixed)?);
        headers.append(COOKIE, HeaderValue::from_bytes(b"other=\xff")?);
        assert!(
            web.token(&headers)
                .is_some_and(|value| value.to_string() == token)
        );

        let invalid = HeaderValue::from_bytes(b"__Host-authkit=\xff")?;
        headers.append(COOKIE, invalid.clone());
        assert!(web.token(&headers).is_none());

        headers.insert(COOKIE, invalid);
        assert!(web.token(&headers).is_none());
        Ok(())
    }

    #[test]
    fn origin_must_match_exactly_once() -> TestResult {
        let web = Web::new(HTTPS, TTL).ok_or("valid HTTPS origin rejected")?;
        let mut headers = HeaderMap::new();
        assert!(!web.same_origin(&headers));

        headers.insert(ORIGIN, HeaderValue::from_static(HTTPS));
        assert!(web.same_origin(&headers));
        headers.append(ORIGIN, HeaderValue::from_static(HTTPS));
        assert!(!web.same_origin(&headers));

        for origin in [
            "null",
            "https://other.imyourz.com",
            "https://keelwatch.imyourz.com:8443",
        ] {
            headers.insert(ORIGIN, HeaderValue::from_static(origin));
            assert!(!web.same_origin(&headers));
        }
        Ok(())
    }
}
