use std::{
    net::IpAddr,
    str,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use redis::{Script, aio::ConnectionManager};
use uuid::Uuid;

use crate::{auth::token::RefreshToken, config::Config};

const MAX_USER_AGENT_CHARS: usize = 256;
const CREATE_ATTEMPTS: usize = 3;
const INTERNAL_ERROR_PREFIX: &str = "authkit internal session error: ";

const CREATE_SESSION: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1],
  'user_id', ARGV[1],
  'ver', ARGV[2],
  'refresh', ARGV[3],
  'ip', ARGV[4],
  'user_agent', ARGV[5],
  'login_at', ARGV[6],
  'last_activity', ARGV[6])
redis.call('PEXPIRE', KEYS[1], math.min(tonumber(ARGV[7]), tonumber(ARGV[8])))
redis.call('SADD', KEYS[2], ARGV[9])
redis.call('PEXPIRE', KEYS[2], tonumber(ARGV[8]))
return 1
"#;

const ROTATE_SESSION: &str = r#"
local s = redis.call('HMGET', KEYS[1], 'refresh', 'login_at')
if not s[1] or not s[2] then return 0 end
if s[1] ~= ARGV[1] then redis.call('DEL', KEYS[1]) return -1 end
local left = tonumber(s[2]) + tonumber(ARGV[5]) - tonumber(ARGV[3])
if left <= 0 then redis.call('DEL', KEYS[1]) return 0 end
redis.call('HSET', KEYS[1], 'refresh', ARGV[2], 'last_activity', ARGV[3])
redis.call('PEXPIRE', KEYS[1], math.min(left, tonumber(ARGV[4])))
return 1
"#;

const TOUCH_SESSION: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
local s = redis.call('HMGET', KEYS[1], 'user_id', 'ver', 'last_activity')
if not s[1] or not s[2] or not s[3] then return 0 end
if s[1] ~= ARGV[1] or s[2] ~= ARGV[2] then return 0 end
local last = tonumber(s[3])
local now = tonumber(ARGV[3])
if not last or not now or now - last <= 60000 then return 0 end
redis.call('HSET', KEYS[1], 'last_activity', ARGV[3])
return 1
"#;

const DELETE_SESSION: &str = r#"
local owner = redis.call('HGET', KEYS[1], 'user_id')
if not owner then
  redis.call('SREM', KEYS[2], ARGV[2])
  return 0
end
if owner ~= ARGV[1] then return 0 end
redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[2], ARGV[2])
return 1
"#;

const DELETE_ALL_SESSIONS: &str = r#"
local ids = redis.call('SMEMBERS', KEYS[1])
for _, sid in ipairs(ids) do
  local key = ARGV[1] .. sid
  local owner = redis.call('HGET', key, 'user_id')
  if owner ~= ARGV[2] or ARGV[3] == '' or sid ~= ARGV[3] then
    if owner == ARGV[2] then redis.call('DEL', key) end
    redis.call('SREM', KEYS[1], sid)
  end
end
if ARGV[3] ~= '' then
  local key = ARGV[1] .. ARGV[3]
  if redis.call('HGET', key, 'user_id') == ARGV[2] then
    redis.call('SADD', KEYS[1], ARGV[3])
  end
end
return 1
"#;

pub(crate) struct ClientInfo {
    pub ip: IpAddr,
    pub user_agent: String,
}

pub(crate) struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub ver: i64,
    pub ip: IpAddr,
    pub user_agent: String,
    pub login_at: i64,
    pub last_activity: i64,
}

pub(crate) enum Rotation {
    Rotated(RefreshToken),
    Replayed,
    Missing,
}

#[derive(Clone)]
pub(crate) struct Sessions {
    app_name: String,
    redis: ConnectionManager,
    refresh_ttl: Duration,
    session_max_ttl: Duration,
}

impl Sessions {
    pub(crate) fn new(config: &Config, redis: ConnectionManager) -> Self {
        Self {
            app_name: config.app_name.clone(),
            redis,
            refresh_ttl: config.refresh_ttl,
            session_max_ttl: config.session_max_ttl,
        }
    }

    pub(crate) async fn create(
        &self,
        user: Uuid,
        ver: i64,
        client: &ClientInfo,
    ) -> Result<(Uuid, RefreshToken), redis::RedisError> {
        let user_agent: String = client
            .user_agent
            .chars()
            .take(MAX_USER_AGENT_CHARS)
            .collect();
        let now = now_ms()?;
        let refresh_ttl = duration_ms(self.refresh_ttl)?;
        let session_max_ttl = duration_ms(self.session_max_ttl)?;
        let mut connection = self.redis.clone();

        for _ in 0..CREATE_ATTEMPTS {
            let (sid, secret) = random_material()?;
            let refresh = RefreshToken::from_secret(sid, secret);
            let status: i64 = Script::new(CREATE_SESSION)
                .key(session_key(&self.app_name, sid))
                .key(user_sessions_key(&self.app_name, user))
                .arg(user.to_string())
                .arg(ver)
                .arg(refresh.hash())
                .arg(client.ip.to_string())
                .arg(&user_agent)
                .arg(now)
                .arg(refresh_ttl)
                .arg(session_max_ttl)
                .arg(sid.to_string())
                .invoke_async(&mut connection)
                .await?;
            if status == 1 {
                return Ok((sid, refresh));
            }
        }

        Err(internal_redis_error(
            "could not allocate a unique session id",
        ))
    }

    pub(crate) async fn get(&self, sid: Uuid) -> Result<Option<Session>, redis::RedisError> {
        let mut connection = self.redis.clone();
        let values: Vec<Option<Vec<u8>>> = redis::cmd("HMGET")
            .arg(session_key(&self.app_name, sid))
            .arg("user_id")
            .arg("ver")
            .arg("refresh")
            .arg("ip")
            .arg("user_agent")
            .arg("login_at")
            .arg("last_activity")
            .query_async(&mut connection)
            .await?;
        if values.len() != 7 {
            return Ok(None);
        }
        let Some(fields) = values
            .iter()
            .map(|value| {
                value
                    .as_deref()
                    .and_then(|bytes| str::from_utf8(bytes).ok())
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };

        let Ok(user_id) = Uuid::parse_str(fields[0]) else {
            return Ok(None);
        };
        let Ok(ver) = fields[1].parse::<i64>() else {
            return Ok(None);
        };
        let Ok(ip) = fields[3].parse::<IpAddr>() else {
            return Ok(None);
        };
        let Ok(login_at) = fields[5].parse::<i64>() else {
            return Ok(None);
        };
        let Ok(last_activity) = fields[6].parse::<i64>() else {
            return Ok(None);
        };
        if ver < 0
            || login_at < 0
            || last_activity < 0
            || fields[4].chars().count() > MAX_USER_AGENT_CHARS
            || !is_sha256_hex(fields[2])
        {
            return Ok(None);
        }

        Ok(Some(Session {
            id: sid,
            user_id,
            ver,
            ip,
            user_agent: fields[4].to_owned(),
            login_at,
            last_activity,
        }))
    }

    pub(crate) async fn rotate(&self, token: &RefreshToken) -> Result<Rotation, redis::RedisError> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|_| random_source_error())?;
        let rotated = RefreshToken::from_secret(token.sid, secret);
        let mut connection = self.redis.clone();
        let status: i64 = Script::new(ROTATE_SESSION)
            .key(session_key(&self.app_name, token.sid))
            .arg(token.hash())
            .arg(rotated.hash())
            .arg(now_ms()?)
            .arg(duration_ms(self.refresh_ttl)?)
            .arg(duration_ms(self.session_max_ttl)?)
            .invoke_async(&mut connection)
            .await?;

        match status {
            1 => Ok(Rotation::Rotated(rotated)),
            0 => Ok(Rotation::Missing),
            -1 => Ok(Rotation::Replayed),
            _ => Err(internal_redis_error("unexpected session rotation result")),
        }
    }

    pub(crate) async fn touch(&self, session: &Session) -> Result<(), redis::RedisError> {
        let mut connection = self.redis.clone();
        let _: i64 = Script::new(TOUCH_SESSION)
            .key(session_key(&self.app_name, session.id))
            .arg(session.user_id.to_string())
            .arg(session.ver)
            .arg(now_ms()?)
            .invoke_async(&mut connection)
            .await?;
        Ok(())
    }

    pub(crate) async fn list(&self, user: Uuid) -> Result<Vec<Session>, redis::RedisError> {
        let set_key = user_sessions_key(&self.app_name, user);
        let mut connection = self.redis.clone();
        let members: Vec<String> = redis::cmd("SMEMBERS")
            .arg(&set_key)
            .query_async(&mut connection)
            .await?;
        let mut sessions = Vec::new();

        for member in members {
            let Ok(sid) = Uuid::parse_str(&member) else {
                remove_session_member(&mut connection, &set_key, &member).await?;
                continue;
            };
            if sid.to_string() != member {
                remove_session_member(&mut connection, &set_key, &member).await?;
                continue;
            }
            match self.get(sid).await? {
                Some(session) if session.user_id == user => sessions.push(session),
                _ => remove_session_member(&mut connection, &set_key, &member).await?,
            }
        }

        Ok(sessions)
    }

    pub(crate) async fn delete(&self, user: Uuid, sid: Uuid) -> Result<bool, redis::RedisError> {
        let mut connection = self.redis.clone();
        let status: i64 = Script::new(DELETE_SESSION)
            .key(session_key(&self.app_name, sid))
            .key(user_sessions_key(&self.app_name, user))
            .arg(user.to_string())
            .arg(sid.to_string())
            .invoke_async(&mut connection)
            .await?;
        Ok(status == 1)
    }

    pub(crate) async fn delete_all(
        &self,
        user: Uuid,
        except: Option<Uuid>,
    ) -> Result<(), redis::RedisError> {
        let mut connection = self.redis.clone();
        let _: i64 = Script::new(DELETE_ALL_SESSIONS)
            .key(user_sessions_key(&self.app_name, user))
            .arg(format!("{}:auth:session:", self.app_name))
            .arg(user.to_string())
            .arg(except.map_or_else(String::new, |sid| sid.to_string()))
            .invoke_async(&mut connection)
            .await?;
        Ok(())
    }
}

fn session_key(app_name: &str, sid: Uuid) -> String {
    format!("{app_name}:auth:session:{sid}")
}

fn user_sessions_key(app_name: &str, user: Uuid) -> String {
    format!("{app_name}:auth:user:{user}:sessions")
}

fn now_ms() -> Result<i64, redis::RedisError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| internal_redis_error("system clock is before the Unix epoch"))?
        .as_millis();
    i64::try_from(millis).map_err(|_| internal_redis_error("system clock value is too large"))
}

fn duration_ms(duration: Duration) -> Result<i64, redis::RedisError> {
    i64::try_from(duration.as_millis())
        .map_err(|_| internal_redis_error("session lifetime is too large"))
}

fn random_material() -> Result<(Uuid, [u8; 32]), redis::RedisError> {
    let mut random = [0u8; 48];
    getrandom::fill(&mut random).map_err(|_| random_source_error())?;
    let (id_bytes, secret_bytes) = random.split_at(16);
    let mut id_bytes = <[u8; 16]>::try_from(id_bytes).map_err(|_| random_source_error())?;
    let secret = <[u8; 32]>::try_from(secret_bytes).map_err(|_| random_source_error())?;
    id_bytes[6] = (id_bytes[6] & 0x0f) | 0x40;
    id_bytes[8] = (id_bytes[8] & 0x3f) | 0x80;
    Ok((Uuid::from_bytes(id_bytes), secret))
}

fn random_source_error() -> redis::RedisError {
    internal_redis_error("operating system random source failed")
}

fn internal_redis_error(message: &'static str) -> redis::RedisError {
    redis::RedisError::from(std::io::Error::other(format!(
        "{INTERNAL_ERROR_PREFIX}{message}"
    )))
}

pub(crate) fn is_internal_error(error: &redis::RedisError) -> bool {
    error.kind() == redis::ErrorKind::Io
        && std::error::Error::source(error)
            .is_some_and(|source| source.to_string().starts_with(INTERNAL_ERROR_PREFIX))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

async fn remove_session_member(
    connection: &mut ConnectionManager,
    set_key: &str,
    member: &str,
) -> Result<(), redis::RedisError> {
    let _: i64 = redis::cmd("SREM")
        .arg(set_key)
        .arg(member)
        .query_async(connection)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        error::Error,
        net::{IpAddr, Ipv4Addr},
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use redis::aio::ConnectionManager;
    use uuid::Uuid;

    use crate::config::Config;

    use super::{ClientInfo, Rotation, Sessions, session_key, user_sessions_key};

    static NEXT_APP: AtomicU64 = AtomicU64::new(1);

    type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

    struct Context {
        app_name: String,
        redis: ConnectionManager,
        sessions: Sessions,
    }

    async fn context() -> Result<Context, Box<dyn Error + Send + Sync>> {
        let url = std::env::var("AUTHKIT_TEST_REDIS_URL")?;
        let client = redis::Client::open(url.as_str())?;
        let redis = client.get_connection_manager().await?;
        let app_name = format!(
            "authkit-task5-test-{}-{}",
            std::process::id(),
            NEXT_APP.fetch_add(1, Ordering::Relaxed)
        );
        let sessions = Sessions::new(&Config::new(&app_name, "x".repeat(32)), redis.clone());
        Ok(Context {
            app_name,
            redis,
            sessions,
        })
    }

    fn client_info(user_agent: impl Into<String>) -> ClientInfo {
        ClientInfo {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            user_agent: user_agent.into(),
        }
    }

    fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| i64::try_from(duration.as_millis()).unwrap_or_default())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn create_truncates_user_agent_and_stores_only_the_refresh_hash() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(1);
        let (_, refresh) = context
            .sessions
            .create(user, 3, &client_info("🦀".repeat(300)))
            .await?;
        let session = context
            .sessions
            .get(refresh.sid)
            .await?
            .ok_or_else(|| std::io::Error::other("created session was not readable"))?;
        let key = session_key(&context.app_name, refresh.sid);
        let mut redis = context.redis.clone();
        let stored_hash: Option<String> = redis::cmd("HGET")
            .arg(&key)
            .arg("refresh")
            .query_async(&mut redis)
            .await?;

        assert_eq!(session.user_id, user);
        assert_eq!(session.ver, 3);
        assert_eq!(session.user_agent.chars().count(), 256);
        assert_eq!(session.ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(stored_hash.is_some());
        if let Some(stored_hash) = stored_hash {
            assert_eq!(stored_hash.len(), 64);
            assert!(!stored_hash.contains(&refresh.to_string()));
        }
        Ok(())
    }

    #[tokio::test]
    async fn rotation_replay_and_twenty_concurrent_rotations_delete_the_session() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(2);
        let (sid, refresh) = context
            .sessions
            .create(user, 1, &client_info("test"))
            .await?;

        let first = context.sessions.rotate(&refresh).await?;
        let Rotation::Rotated(_) = first else {
            return Err(std::io::Error::other("first rotation must succeed").into());
        };
        assert!(matches!(
            context.sessions.rotate(&refresh).await?,
            Rotation::Replayed
        ));
        assert!(context.sessions.get(sid).await?.is_none());

        let (sid, refresh) = context
            .sessions
            .create(user, 1, &client_info("test"))
            .await?;
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let sessions = context.sessions.clone();
            let refresh = refresh.clone();
            tasks.push(tokio::spawn(async move { sessions.rotate(&refresh).await }));
        }
        let mut rotated = 0;
        for task in tasks {
            if let Rotation::Rotated(_) = task.await?? {
                rotated += 1;
            }
        }

        assert_eq!(rotated, 1);
        assert!(context.sessions.get(sid).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn deleted_sessions_cannot_be_restored_by_rotation_or_touch() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(3);
        let (sid, refresh) = context
            .sessions
            .create(user, 2, &client_info("test"))
            .await?;
        let session = context
            .sessions
            .get(sid)
            .await?
            .ok_or_else(|| std::io::Error::other("created session was not readable"))?;
        assert!(context.sessions.delete(user, sid).await?);

        let (rotation, touch) = tokio::join!(
            context.sessions.rotate(&refresh),
            context.sessions.touch(&session)
        );
        assert!(matches!(rotation?, Rotation::Missing));
        touch?;
        assert!(context.sessions.get(sid).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn refreshes_never_extend_a_session_past_its_maximum_age() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(4);
        let mut config = Config::new(&context.app_name, "x".repeat(32));
        config.refresh_ttl = Duration::from_secs(10);
        config.session_max_ttl = Duration::from_millis(500);
        let sessions = Sessions::new(&config, context.redis.clone());
        let (sid, refresh) = sessions.create(user, 1, &client_info("test")).await?;
        let key = session_key(&context.app_name, sid);
        let mut redis = context.redis.clone();
        let old_login = now_ms().saturating_sub(400);
        redis::cmd("HSET")
            .arg(&key)
            .arg("login_at")
            .arg(old_login)
            .query_async::<i64>(&mut redis)
            .await?;

        let rotated = sessions.rotate(&refresh).await?;
        let Rotation::Rotated(rotated) = rotated else {
            return Err(std::io::Error::other("rotation before maximum age must succeed").into());
        };
        let pttl: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut redis).await?;
        assert!(pttl > 0 && pttl <= 100);

        redis::cmd("HSET")
            .arg(&key)
            .arg("login_at")
            .arg(now_ms().saturating_sub(501))
            .query_async::<i64>(&mut redis)
            .await?;
        assert!(matches!(
            sessions.rotate(&rotated).await?,
            Rotation::Missing
        ));
        assert!(sessions.get(sid).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn delete_checks_ownership_and_deletes_even_if_the_set_lost_the_id() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(5);
        let (sid, _) = context
            .sessions
            .create(user, 1, &client_info("test"))
            .await?;
        let key = session_key(&context.app_name, sid);
        let set = user_sessions_key(&context.app_name, user);
        let mut redis = context.redis.clone();

        assert!(!context.sessions.delete(Uuid::from_u128(6), sid).await?);
        assert!(context.sessions.get(sid).await?.is_some());
        redis::cmd("SREM")
            .arg(&set)
            .arg(sid.to_string())
            .query_async::<i64>(&mut redis)
            .await?;
        assert!(context.sessions.delete(user, sid).await?);
        let exists: i64 = redis::cmd("EXISTS")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert_eq!(exists, 0);
        Ok(())
    }

    #[tokio::test]
    async fn delete_all_keeps_only_the_exempt_session_and_list_removes_stale_ids() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(7);
        let (keep, _) = context
            .sessions
            .create(user, 1, &client_info("keep"))
            .await?;
        let (remove, _) = context
            .sessions
            .create(user, 1, &client_info("remove"))
            .await?;
        let (expired, _) = context
            .sessions
            .create(user, 1, &client_info("expired"))
            .await?;
        let mut redis = context.redis.clone();
        redis::cmd("DEL")
            .arg(session_key(&context.app_name, expired))
            .query_async::<i64>(&mut redis)
            .await?;

        let before = context.sessions.list(user).await?;
        assert_eq!(before.len(), 2);
        let members: Vec<String> = redis::cmd("SMEMBERS")
            .arg(user_sessions_key(&context.app_name, user))
            .query_async(&mut redis)
            .await?;
        assert!(!members.contains(&expired.to_string()));

        context.sessions.delete_all(user, Some(keep)).await?;
        let after = context.sessions.list(user).await?;
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, keep);
        assert!(context.sessions.get(remove).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn get_rejects_a_session_with_a_missing_user_id() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(8);
        let (sid, _) = context
            .sessions
            .create(user, 1, &client_info("test"))
            .await?;
        let mut redis = context.redis.clone();
        redis::cmd("HDEL")
            .arg(session_key(&context.app_name, sid))
            .arg("user_id")
            .query_async::<i64>(&mut redis)
            .await?;

        assert!(context.sessions.get(sid).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn touch_updates_activity_only_after_sixty_seconds() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(9);
        let (sid, _) = context
            .sessions
            .create(user, 1, &client_info("test"))
            .await?;
        let session = context
            .sessions
            .get(sid)
            .await?
            .ok_or_else(|| std::io::Error::other("created session was not readable"))?;
        let key = session_key(&context.app_name, sid);
        let mut redis = context.redis.clone();

        context.sessions.touch(&session).await?;
        let recent: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("last_activity")
            .query_async(&mut redis)
            .await?;
        assert_eq!(recent, session.last_activity);

        let stale = now_ms().saturating_sub(60_001);
        redis::cmd("HSET")
            .arg(&key)
            .arg("last_activity")
            .arg(stale)
            .query_async::<i64>(&mut redis)
            .await?;
        context.sessions.touch(&session).await?;
        let updated: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("last_activity")
            .query_async(&mut redis)
            .await?;
        assert!(updated > stale);
        context.sessions.touch(&session).await?;
        let unchanged: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("last_activity")
            .query_async(&mut redis)
            .await?;
        assert_eq!(unchanged, updated);
        Ok(())
    }

    #[test]
    fn operating_system_random_failures_are_marked_as_internal() {
        let error = super::random_source_error();
        assert!(super::is_internal_error(&error));
        assert!(matches!(
            crate::http::error::Error::from(error),
            crate::http::error::Error::Internal(_)
        ));
        assert!(!super::is_internal_error(&redis::RedisError::from(
            std::io::Error::other("Redis connection failed")
        )));
    }
}
