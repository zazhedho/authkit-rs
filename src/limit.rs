use std::{net::IpAddr, time::Duration};

use redis::{Script, aio::ConnectionManager};
use sha2::{Digest, Sha256};

use crate::{
    config::{Config, Limits},
    http::error::Error,
};

const PER_MINUTE: &str = r#"
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('PEXPIRE', KEYS[1], 60000) end
if count > tonumber(ARGV[1]) then
  local wait = redis.call('PTTL', KEYS[1])
  if wait < 1 then wait = 1 end
  return wait
end
return 0
"#;

const RESERVE: &str = r#"
-- KEYS: pair count, pair block [, email count, email pause]
-- ARGV: pair limit, pair window, pair block, email limit, email window, max pause (ms)
local wait = redis.call('PTTL', KEYS[2])
if KEYS[4] then wait = math.max(wait, redis.call('PTTL', KEYS[4])) end
if wait > 0 then return wait end
local function count(key, window)
  local n = redis.call('INCR', key)
  if n == 1 then redis.call('PEXPIRE', key, window) end
  return n
end
if count(KEYS[1], ARGV[2]) >= tonumber(ARGV[1]) then
  redis.call('SET', KEYS[2], 1, 'PX', ARGV[3])
  redis.call('DEL', KEYS[1])
end
if KEYS[3] then
  local over = count(KEYS[3], ARGV[5]) - tonumber(ARGV[4])
  if over > 0 then
    redis.call('SET', KEYS[4], 1, 'PX', math.min(1000 * 2 ^ math.min(over - 1, 20), tonumber(ARGV[6])))
  end
end
return 0
"#;

#[derive(Clone)]
pub(crate) struct Limiter {
    app_name: String,
    redis: ConnectionManager,
    limits: Limits,
}

impl Limiter {
    pub(crate) fn new(config: &Config, redis: ConnectionManager) -> Self {
        Self {
            app_name: config.app_name.clone(),
            redis,
            limits: config.limits.clone(),
        }
    }

    pub(crate) async fn per_minute(&self, group: &str, ip: IpAddr, max: u32) -> Result<(), Error> {
        let mut connection = self.redis.clone();
        let wait: i64 = Script::new(PER_MINUTE)
            .key(format!(
                "{}:auth:minute:{group}:{}",
                self.app_name,
                ip_bucket(ip)
            ))
            .arg(max)
            .invoke_async(&mut connection)
            .await?;
        if wait > 0 {
            return Err(Error::TooManyRequests {
                retry_after: Duration::from_millis(u64::try_from(wait).unwrap_or(1).max(1)),
            });
        }
        Ok(())
    }

    pub(crate) async fn reserve(&self, pair: &str, email: Option<&str>) -> Result<(), Error> {
        let mut connection = self.redis.clone();
        let script = Script::new(RESERVE);
        let mut invocation = script.prepare_invoke();
        invocation
            .key(self.pair_count(pair))
            .key(self.pair_block(pair))
            .arg(self.limits.pair_failures)
            .arg(duration_ms(self.limits.pair_window)?)
            .arg(duration_ms(self.limits.pair_block)?)
            .arg(self.limits.email_failures)
            .arg(duration_ms(self.limits.email_window)?)
            .arg(duration_ms(self.limits.email_max_delay)?);
        if let Some(email) = email {
            invocation
                .key(self.email_count(email))
                .key(self.email_pause(email));
        }
        let wait: i64 = invocation.invoke_async(&mut connection).await?;
        if wait > 0 {
            return Err(Error::TooManyRequests {
                retry_after: Duration::from_millis(u64::try_from(wait).unwrap_or(1).max(1)),
            });
        }
        Ok(())
    }

    pub(crate) async fn clear(&self, pair: Option<&str>, email: Option<&str>) -> Result<(), Error> {
        let mut keys = Vec::with_capacity(4);
        if let Some(pair) = pair {
            keys.extend([self.pair_count(pair), self.pair_block(pair)]);
        }
        if let Some(email) = email {
            keys.extend([self.email_count(email), self.email_pause(email)]);
        }
        if keys.is_empty() {
            return Ok(());
        }
        let mut connection = self.redis.clone();
        let _: i64 = redis::cmd("DEL")
            .arg(keys)
            .query_async(&mut connection)
            .await?;
        Ok(())
    }

    fn pair_count(&self, pair: &str) -> String {
        format!("{}:auth:attempt:pair:{pair}:count", self.app_name)
    }

    fn pair_block(&self, pair: &str) -> String {
        format!("{}:auth:attempt:pair:{pair}:block", self.app_name)
    }

    fn email_count(&self, email: &str) -> String {
        format!(
            "{}:auth:attempt:email:{}:count",
            self.app_name,
            email_hash(email)
        )
    }

    fn email_pause(&self, email: &str) -> String {
        format!(
            "{}:auth:attempt:email:{}:pause",
            self.app_name,
            email_hash(email)
        )
    }
}

pub(crate) fn login_pair(ip: IpAddr, email: &str) -> String {
    format!("login:{}:{}", ip_bucket(ip), email_hash(email))
}

fn ip_bucket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            )
        }
    }
}

fn email_hash(email: &str) -> String {
    Sha256::digest(email.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn duration_ms(duration: Duration) -> Result<i64, Error> {
    i64::try_from(duration.as_millis()).map_err(|error| Error::Internal(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{email_hash, ip_bucket, login_pair};

    #[test]
    fn ipv6_attempt_keys_share_the_first_sixty_four_bits_and_hash_email() {
        let first: IpAddr = "2001:db8:1234:5678::1"
            .parse()
            .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
        let second: IpAddr = "2001:db8:1234:5678:ffff::9"
            .parse()
            .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
        assert_eq!(ip_bucket(first), ip_bucket(second));
        assert!(!login_pair(first, "owner@example.test").contains("owner@example.test"));
        assert_eq!(email_hash("owner@example.test").len(), 64);
    }
}
