use std::{
    net::IpAddr,
    str,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use redis::{Script, aio::ConnectionManager};
use uuid::Uuid;

use crate::{auth::token::RefreshToken, config::Config, http::error::Error};

const MAX_USER_AGENT_CHARS: usize = 256;
const MAX_SESSIONS_PER_USER: usize = 100;
const CREATE_ATTEMPTS: usize = 3;

const CREATE_SESSION: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
local maximum = tonumber(ARGV[10])
if redis.call('SCARD', KEYS[2]) >= maximum then
  local members = redis.call('SMEMBERS', KEYS[2])
  local active = {}
  for _, sid in ipairs(members) do
    local key = ARGV[9] .. sid
    local owner = redis.call('HGET', key, 'user_id')
    if owner ~= ARGV[1] then
      redis.call('SREM', KEYS[2], sid)
    else
      local login_at = tonumber(redis.call('HGET', key, 'login_at')) or 0
      table.insert(active, {sid, login_at})
    end
  end
  if #active >= maximum then
    table.sort(active, function(left, right)
      if left[2] == right[2] then return left[1] < right[1] end
      return left[2] < right[2]
    end)
    for index = 1, #active - maximum + 1 do
      redis.call('DEL', ARGV[9] .. active[index][1])
      redis.call('SREM', KEYS[2], active[index][1])
    end
  end
end
-- Web creation and touch use the same clock as Redis expiry.
local now = ARGV[6]
local web_marker = {}
if now == '' then
  local time = redis.call('TIME')
  now = time[1] * 1000 + math.floor(time[2] / 1000)
  web_marker = {'web', '1'}
end
redis.call('HSET', KEYS[1],
  'user_id', ARGV[1],
  'ver', ARGV[2],
  'refresh', ARGV[3],
  'ip', ARGV[4],
  'user_agent', ARGV[5],
  'login_at', now,
  'last_activity', now,
  unpack(web_marker))
redis.call('PEXPIRE', KEYS[1], math.min(tonumber(ARGV[7]), tonumber(ARGV[8])))
redis.call('SADD', KEYS[2], ARGV[11])
redis.call('PEXPIRE', KEYS[2], tonumber(ARGV[8]))
return 1
"#;

const ROTATE_SESSION: &str = r#"
local s = redis.call('HMGET', KEYS[1], 'refresh', 'login_at', 'web')
if s[3] or not s[1] or not s[2] then return 0 end
if s[1] ~= ARGV[1] then redis.call('DEL', KEYS[1]) return -1 end
local left = tonumber(s[2]) + tonumber(ARGV[5]) - tonumber(ARGV[3])
if left <= 0 then redis.call('DEL', KEYS[1]) return 0 end
redis.call('HSET', KEYS[1], 'refresh', ARGV[2], 'last_activity', ARGV[3])
redis.call('PEXPIRE', KEYS[1], math.min(left, tonumber(ARGV[4])))
return 1
"#;

const CHECK_REFRESH: &str = r#"
local s = redis.call('HMGET', KEYS[1], 'refresh', 'user_id', 'web')
if s[3] or not s[1] then return '0|' end
local owner = s[2] or ''
if s[1] ~= ARGV[1] then
  redis.call('DEL', KEYS[1])
  return '-1|' .. owner
end
return '1|' .. owner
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

const TOUCH_WEB_SESSION: &str = r#"
local s = redis.call('HMGET', KEYS[1], 'user_id', 'ver', 'refresh', 'login_at', 'last_activity', 'web')
if s[6] ~= '1' then return 0 end
if s[1] ~= ARGV[1] or s[2] ~= ARGV[2] or s[3] ~= ARGV[3] then return 0 end
local login_at = tonumber(s[4])
local last_activity = tonumber(s[5])
if not login_at or not last_activity then return 0 end
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local idle_ttl = tonumber(ARGV[4])
local deadline = login_at + tonumber(ARGV[5])
if deadline <= now then redis.call('DEL', KEYS[1]) return 0 end
if now - last_activity <= math.min(60000, idle_ttl / 2) then return 0 end
redis.call('HSET', KEYS[1], 'last_activity', now)
redis.call('PEXPIREAT', KEYS[1], math.min(deadline, now + idle_ttl))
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
    secret_hash: String,
    web: bool,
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

pub(crate) enum RefreshCheck {
    Valid,
    Replayed(Option<Uuid>),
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
    ) -> Result<(Uuid, RefreshToken), Error> {
        self.create_with_hash(user, ver, client, RefreshToken::hash, Some(now_ms()?))
            .await
    }

    pub(crate) async fn create_web(
        &self,
        user: Uuid,
        ver: i64,
        client: &ClientInfo,
    ) -> Result<(Uuid, RefreshToken), Error> {
        self.create_with_hash(user, ver, client, RefreshToken::web_hash, None)
            .await
    }

    async fn create_with_hash(
        &self,
        user: Uuid,
        ver: i64,
        client: &ClientInfo,
        hash: fn(&RefreshToken) -> String,
        now: Option<i64>,
    ) -> Result<(Uuid, RefreshToken), Error> {
        let user_agent: String = client
            .user_agent
            .chars()
            .take(MAX_USER_AGENT_CHARS)
            .collect();
        let now = now.map(|now| now.to_string()).unwrap_or_default();
        let refresh_ttl = duration_ms(self.refresh_ttl)?;
        let session_max_ttl = duration_ms(self.session_max_ttl)?;
        let mut connection = self.redis.clone();

        for _ in 0..CREATE_ATTEMPTS {
            let (sid, secret) = random_material()?;
            let token = RefreshToken::from_secret(sid, secret);
            let status: i64 = Script::new(CREATE_SESSION)
                .key(session_key(&self.app_name, sid))
                .key(user_sessions_key(&self.app_name, user))
                .arg(user.to_string())
                .arg(ver)
                .arg(hash(&token))
                .arg(client.ip.to_string())
                .arg(&user_agent)
                .arg(&now)
                .arg(refresh_ttl)
                .arg(session_max_ttl)
                .arg(format!("{}:auth:session:", self.app_name))
                .arg(MAX_SESSIONS_PER_USER)
                .arg(sid.to_string())
                .invoke_async(&mut connection)
                .await?;
            match status {
                1 => return Ok((sid, token)),
                0 => {}
                _ => return Err(internal_error("unexpected session creation result")),
            }
        }

        Err(internal_error("could not allocate a unique session id"))
    }

    pub(crate) async fn get(&self, sid: Uuid) -> Result<Option<Session>, Error> {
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
            .arg("web")
            .query_async(&mut connection)
            .await?;
        if values.len() != 8 {
            return Ok(None);
        }
        let Some(fields) = values[..7]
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
            secret_hash: fields[2].to_owned(),
            web: values[7].as_deref() == Some(b"1"),
            ip,
            user_agent: fields[4].to_owned(),
            login_at,
            last_activity,
        }))
    }

    pub(crate) async fn get_web(&self, token: &RefreshToken) -> Result<Option<Session>, Error> {
        Ok(self
            .get(token.sid)
            .await?
            .filter(|session| session.web && session.secret_hash == token.web_hash()))
    }

    pub(crate) async fn rotate(&self, token: &RefreshToken) -> Result<Rotation, Error> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|error| Error::Internal(Box::new(error)))?;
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
            _ => Err(internal_error("unexpected session rotation result")),
        }
    }

    pub(crate) async fn check_refresh(&self, token: &RefreshToken) -> Result<RefreshCheck, Error> {
        let mut connection = self.redis.clone();
        let status: String = Script::new(CHECK_REFRESH)
            .key(session_key(&self.app_name, token.sid))
            .arg(token.hash())
            .invoke_async(&mut connection)
            .await?;
        let Some((status, owner)) = status.split_once('|') else {
            return Err(internal_error("unexpected refresh check result"));
        };
        match status {
            "1" => Ok(RefreshCheck::Valid),
            "0" => Ok(RefreshCheck::Missing),
            "-1" => Ok(RefreshCheck::Replayed(Uuid::parse_str(owner).ok())),
            _ => Err(internal_error("unexpected refresh check result")),
        }
    }

    pub(crate) async fn touch(&self, session: &Session) -> Result<(), Error> {
        let mut connection = self.redis.clone();
        let status: i64 = Script::new(TOUCH_SESSION)
            .key(session_key(&self.app_name, session.id))
            .arg(session.user_id.to_string())
            .arg(session.ver)
            .arg(now_ms()?)
            .invoke_async(&mut connection)
            .await?;
        match status {
            0 | 1 => Ok(()),
            _ => Err(internal_error("unexpected session touch result")),
        }
    }

    pub(crate) async fn touch_web(&self, session: &Session) -> Result<(), Error> {
        let mut connection = self.redis.clone();
        let status: i64 = Script::new(TOUCH_WEB_SESSION)
            .key(session_key(&self.app_name, session.id))
            .arg(session.user_id.to_string())
            .arg(session.ver)
            .arg(&session.secret_hash)
            .arg(duration_ms(self.refresh_ttl)?)
            .arg(duration_ms(self.session_max_ttl)?)
            .invoke_async(&mut connection)
            .await?;
        match status {
            0 | 1 => Ok(()),
            _ => Err(internal_error("unexpected web session touch result")),
        }
    }

    pub(crate) async fn list(&self, user: Uuid) -> Result<Vec<Session>, Error> {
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

    pub(crate) async fn delete(&self, user: Uuid, sid: Uuid) -> Result<bool, Error> {
        let mut connection = self.redis.clone();
        let status: i64 = Script::new(DELETE_SESSION)
            .key(session_key(&self.app_name, sid))
            .key(user_sessions_key(&self.app_name, user))
            .arg(user.to_string())
            .arg(sid.to_string())
            .invoke_async(&mut connection)
            .await?;
        match status {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(internal_error("unexpected session deletion result")),
        }
    }

    pub(crate) async fn delete_all(&self, user: Uuid, except: Option<Uuid>) -> Result<(), Error> {
        let mut connection = self.redis.clone();
        let status: i64 = Script::new(DELETE_ALL_SESSIONS)
            .key(user_sessions_key(&self.app_name, user))
            .arg(format!("{}:auth:session:", self.app_name))
            .arg(user.to_string())
            .arg(except.map_or_else(String::new, |sid| sid.to_string()))
            .invoke_async(&mut connection)
            .await?;
        match status {
            1 => Ok(()),
            _ => Err(internal_error("unexpected delete-all result")),
        }
    }
}

fn session_key(app_name: &str, sid: Uuid) -> String {
    format!("{app_name}:auth:session:{sid}")
}

fn user_sessions_key(app_name: &str, user: Uuid) -> String {
    format!("{app_name}:auth:user:{user}:sessions")
}

fn now_ms() -> Result<i64, Error> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| Error::Internal(Box::new(error)))?
        .as_millis();
    i64::try_from(millis).map_err(|error| Error::Internal(Box::new(error)))
}

fn duration_ms(duration: Duration) -> Result<i64, Error> {
    i64::try_from(duration.as_millis()).map_err(|error| Error::Internal(Box::new(error)))
}

fn random_material() -> Result<(Uuid, [u8; 32]), Error> {
    let mut random = [0u8; 48];
    getrandom::fill(&mut random).map_err(|error| Error::Internal(Box::new(error)))?;
    let (id_bytes, secret_bytes) = random.split_at(16);
    let mut id_bytes =
        <[u8; 16]>::try_from(id_bytes).map_err(|error| Error::Internal(Box::new(error)))?;
    let secret =
        <[u8; 32]>::try_from(secret_bytes).map_err(|error| Error::Internal(Box::new(error)))?;
    id_bytes[6] = (id_bytes[6] & 0x0f) | 0x40;
    id_bytes[8] = (id_bytes[8] & 0x3f) | 0x80;
    Ok((Uuid::from_bytes(id_bytes), secret))
}

fn internal_error(message: &'static str) -> Error {
    Error::Internal(Box::new(std::io::Error::other(message)))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

async fn remove_session_member(
    connection: &mut ConnectionManager,
    set_key: &str,
    member: &str,
) -> Result<(), Error> {
    let removed: i64 = redis::cmd("SREM")
        .arg(set_key)
        .arg(member)
        .query_async(connection)
        .await?;
    match removed {
        0 | 1 => Ok(()),
        _ => Err(internal_error("unexpected session-set removal result")),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        error::Error,
        net::{IpAddr, Ipv4Addr},
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use redis::aio::{ConnectionManager, ConnectionManagerConfig};
    use uuid::Uuid;

    use crate::{auth::token::RefreshToken, config::Config};

    use super::{
        ClientInfo, MAX_SESSIONS_PER_USER, RefreshCheck, Rotation, Sessions, session_key,
        user_sessions_key,
    };
    use tokio::task::JoinSet;

    static NEXT_APP: AtomicU64 = AtomicU64::new(1);

    #[derive(Debug)]
    struct TestError(Box<dyn Error + Send + Sync>);

    impl std::fmt::Display for TestError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            std::fmt::Display::fmt(self.0.as_ref(), formatter)
        }
    }

    impl Error for TestError {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(self.0.as_ref())
        }
    }

    impl From<crate::http::error::Error> for TestError {
        fn from(error: crate::http::error::Error) -> Self {
            match error {
                crate::http::error::Error::Internal(error)
                | crate::http::error::Error::Unavailable(error) => Self(error),
                _ => Self(Box::new(std::io::Error::other("unexpected session error"))),
            }
        }
    }

    impl From<redis::RedisError> for TestError {
        fn from(error: redis::RedisError) -> Self {
            Self(Box::new(error))
        }
    }

    impl From<std::io::Error> for TestError {
        fn from(error: std::io::Error) -> Self {
            Self(Box::new(error))
        }
    }

    impl From<Box<dyn Error + Send + Sync>> for TestError {
        fn from(error: Box<dyn Error + Send + Sync>) -> Self {
            Self(error)
        }
    }

    impl From<tokio::task::JoinError> for TestError {
        fn from(error: tokio::task::JoinError) -> Self {
            Self(Box::new(error))
        }
    }

    type TestResult = Result<(), TestError>;

    struct Context {
        app_name: String,
        redis: ConnectionManager,
        sessions: Sessions,
    }

    async fn context() -> Result<Context, Box<dyn Error + Send + Sync>> {
        let url = std::env::var("AUTHKIT_TEST_REDIS_URL")?;
        let client = redis::Client::open(url.as_str())?;
        let redis = client
            .get_connection_manager_with_config(
                ConnectionManagerConfig::new().set_response_timeout(Some(Duration::from_secs(30))),
            )
            .await?;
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
    async fn web_session_survives_concurrent_use() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(1);
        let (sid, token) = context
            .sessions
            .create_web(user, 3, &client_info("browser"))
            .await?;
        let mut tasks = JoinSet::new();
        for _ in 0..20 {
            let sessions = context.sessions.clone();
            let token = token.clone();
            tasks.spawn(async move { sessions.get_web(&token).await });
        }
        while let Some(result) = tasks.join_next().await {
            assert!(result??.is_some_and(|session| session.id == sid));
        }
        assert!(context.sessions.get_web(&token).await?.is_some());
        let listed = context.sessions.list(user).await?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, sid);
        Ok(())
    }

    #[tokio::test]
    async fn web_and_refresh_secrets_are_not_interchangeable() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(1);
        let (sid, web) = context
            .sessions
            .create_web(user, 1, &client_info("browser"))
            .await?;
        let (bearer_sid, refresh) = context
            .sessions
            .create(user, 1, &client_info("bearer"))
            .await?;
        let mut redis = context.redis.clone();
        let key = session_key(&context.app_name, sid);
        let expiry: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert!(expiry > 0);

        let wrong = RefreshToken::from_secret(sid, [0; 32]);
        for credential in [&web, &wrong] {
            assert!(matches!(
                context.sessions.check_refresh(credential).await?,
                RefreshCheck::Missing
            ));
            assert!(matches!(
                context.sessions.rotate(credential).await?,
                Rotation::Missing
            ));
            assert!(context.sessions.get_web(&web).await?.is_some());
            let current_expiry: i64 = redis::cmd("PEXPIRETIME")
                .arg(&key)
                .query_async(&mut redis)
                .await?;
            assert_eq!(current_expiry, expiry);
        }
        assert!(context.sessions.get_web(&refresh).await?.is_none());
        assert!(matches!(
            context.sessions.rotate(&refresh).await?,
            Rotation::Rotated(_)
        ));
        assert!(matches!(
            context.sessions.check_refresh(&refresh).await?,
            RefreshCheck::Replayed(Some(owner)) if owner == user
        ));
        assert!(context.sessions.get(bearer_sid).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn get_web_requires_the_marker() -> TestResult {
        let context = context().await?;
        let (sid, token) = context
            .sessions
            .create_web(Uuid::from_u128(1), 1, &client_info("browser"))
            .await?;
        let mut redis = context.redis.clone();
        redis::cmd("HDEL")
            .arg(session_key(&context.app_name, sid))
            .arg("web")
            .query_async::<i64>(&mut redis)
            .await?;

        assert!(context.sessions.get_web(&token).await?.is_none());
        assert!(context.sessions.get(sid).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn wrong_web_secret_keeps_the_session() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(1);
        let (sid, token) = context
            .sessions
            .create_web(user, 1, &client_info("browser"))
            .await?;
        let wrong = RefreshToken::from_secret(sid, [0; 32]);

        assert!(context.sessions.get_web(&wrong).await?.is_none());
        assert!(context.sessions.get_web(&token).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn web_session_idle_limit_slides_to_the_maximum() -> TestResult {
        let context = context().await?;
        let mut config = Config::new(&context.app_name, "x".repeat(32));
        config.refresh_ttl = Duration::from_secs(10 * 60);
        config.session_max_ttl = Duration::from_secs(15 * 60);
        let sessions = Sessions::new(&config, context.redis.clone());
        let (sid, token) = sessions
            .create_web(Uuid::from_u128(1), 1, &client_info("browser"))
            .await?;
        let session = sessions
            .get_web(&token)
            .await?
            .ok_or_else(|| std::io::Error::other("web session was not readable"))?;
        let key = session_key(&context.app_name, sid);
        let mut redis = context.redis.clone();

        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(480_000)
            .query_async::<i64>(&mut redis)
            .await?;
        let before: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        sessions.touch_web(&session).await?;
        let after: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert_eq!(after, before);

        let stale = session.login_at - 120_000;
        redis::cmd("HSET")
            .arg(&key)
            .arg("last_activity")
            .arg(stale)
            .query_async::<i64>(&mut redis)
            .await?;
        sessions.touch_web(&session).await?;
        let ttl: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut redis).await?;
        assert!(ttl > 540_000 && ttl <= 600_000);
        let updated: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("last_activity")
            .query_async(&mut redis)
            .await?;
        assert!(updated > stale);

        redis::cmd("HSET")
            .arg(&key)
            .arg("login_at")
            .arg(session.login_at - 14 * 60_000)
            .arg("last_activity")
            .arg(stale)
            .query_async::<i64>(&mut redis)
            .await?;
        sessions.touch_web(&session).await?;
        let ttl: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut redis).await?;
        assert!(ttl > 0 && ttl <= 60_000);

        redis::cmd("HSET")
            .arg(&key)
            .arg("login_at")
            .arg(session.login_at - 16 * 60_000)
            .query_async::<i64>(&mut redis)
            .await?;
        sessions.touch_web(&session).await?;
        let ttl: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut redis).await?;
        assert_eq!(ttl, -2);
        Ok(())
    }

    #[tokio::test]
    async fn web_session_with_a_short_idle_limit_renews_after_half_the_limit() -> TestResult {
        let context = context().await?;
        let mut config = Config::new(&context.app_name, "x".repeat(32));
        config.refresh_ttl = Duration::from_secs(40);
        let mut redis = context.redis;
        let sessions = Sessions::new(&config, redis.clone());
        let (sid, token) = sessions
            .create_web(Uuid::from_u128(1), 1, &client_info("browser"))
            .await?;
        let session = sessions
            .get_web(&token)
            .await?
            .ok_or_else(|| std::io::Error::other("web session was not readable"))?;
        let key = session_key(&context.app_name, sid);
        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(15_000)
            .query_async::<i64>(&mut redis)
            .await?;
        let before: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert!(before > 0);
        sessions.touch_web(&session).await?;
        let after: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert_eq!(after, before);

        redis::cmd("HSET")
            .arg(&key)
            .arg("last_activity")
            .arg(session.login_at - 25_000)
            .query_async::<i64>(&mut redis)
            .await?;
        sessions.touch_web(&session).await?;
        let after: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert!(
            after > before,
            "web touch did not renew the short idle expiry"
        );
        Ok(())
    }

    #[tokio::test]
    async fn bearer_touch_does_not_extend_the_session() -> TestResult {
        let context = context().await?;
        let (sid, _) = context
            .sessions
            .create(Uuid::from_u128(1), 1, &client_info("bearer"))
            .await?;
        let session = context
            .sessions
            .get(sid)
            .await?
            .ok_or_else(|| std::io::Error::other("bearer session was not readable"))?;
        let key = session_key(&context.app_name, sid);
        let mut redis = context.redis.clone();
        let stale = now_ms() - 120_000;
        redis::cmd("HSET")
            .arg(&key)
            .arg("last_activity")
            .arg(stale)
            .query_async::<i64>(&mut redis)
            .await?;

        let before: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut redis).await?;
        context.sessions.touch(&session).await?;
        let after: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut redis).await?;
        let updated: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("last_activity")
            .query_async(&mut redis)
            .await?;
        assert!(after > 0 && after <= before);
        assert!(updated > stale);
        Ok(())
    }

    #[tokio::test]
    async fn redis_holds_only_the_hash() -> TestResult {
        use sha2::{Digest, Sha256};

        let context = context().await?;
        let (sid, token) = context
            .sessions
            .create_web(Uuid::from_u128(1), 1, &client_info("browser"))
            .await?;
        let mut redis = context.redis.clone();
        let fields: Vec<(String, String)> = redis::cmd("HGETALL")
            .arg(session_key(&context.app_name, sid))
            .query_async(&mut redis)
            .await?;
        let expected: String = Sha256::digest(format!("web:{token}"))
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(
            fields
                .iter()
                .any(|(field, value)| field == "refresh" && value == &expected)
        );
        let encoded = token.to_string();
        let (_, secret) = encoded
            .split_once('.')
            .ok_or_else(|| std::io::Error::other("expected an encoded token secret"))?;
        assert!(
            fields
                .iter()
                .all(|(field, value)| !field.contains(secret) && !value.contains(secret))
        );
        Ok(())
    }

    #[tokio::test]
    async fn web_touch_cannot_restore_deleted_or_expired_sessions() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(1);
        let mut redis = context.redis.clone();

        for expire in [false, true] {
            let (sid, token) = context
                .sessions
                .create_web(user, 1, &client_info("browser"))
                .await?;
            let key = session_key(&context.app_name, sid);
            let login_at: i64 = redis::cmd("HGET")
                .arg(&key)
                .arg("login_at")
                .query_async(&mut redis)
                .await?;
            redis::cmd("HSET")
                .arg(&key)
                .arg("last_activity")
                .arg(login_at - 120_000)
                .query_async::<i64>(&mut redis)
                .await?;
            let session = context
                .sessions
                .get_web(&token)
                .await?
                .ok_or_else(|| std::io::Error::other("web session was not readable"))?;

            if expire {
                redis::cmd("PEXPIRE")
                    .arg(&key)
                    .arg(25)
                    .query_async::<i64>(&mut redis)
                    .await?;
                tokio::time::sleep(Duration::from_millis(60)).await;
            } else {
                let (deleted, touched) = tokio::join!(
                    context.sessions.delete(user, sid),
                    context.sessions.touch_web(&session)
                );
                assert!(deleted?);
                touched?;
            }
            context.sessions.touch_web(&session).await?;
            let ttl: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut redis).await?;
            assert_eq!(ttl, -2);
        }
        Ok(())
    }

    #[tokio::test]
    async fn web_and_bearer_sessions_share_the_per_user_limit() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(1);
        let (oldest, web) = context
            .sessions
            .create_web(user, 1, &client_info("oldest"))
            .await?;
        let mut redis = context.redis.clone();
        redis::cmd("HSET")
            .arg(session_key(&context.app_name, oldest))
            .arg("login_at")
            .arg(1)
            .query_async::<i64>(&mut redis)
            .await?;
        for _ in 0..MAX_SESSIONS_PER_USER - 1 {
            context
                .sessions
                .create(user, 1, &client_info("bearer"))
                .await?;
        }
        let (_, newest) = context
            .sessions
            .create_web(user, 1, &client_info("newest"))
            .await?;
        assert_eq!(
            context.sessions.list(user).await?.len(),
            MAX_SESSIONS_PER_USER
        );
        assert!(context.sessions.get_web(&web).await?.is_none());
        assert!(context.sessions.get_web(&newest).await?.is_some());
        context.sessions.delete_all(user, None).await?;
        assert!(context.sessions.get_web(&newest).await?.is_none());
        Ok(())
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
    async fn create_prunes_stale_and_foreign_members_without_deleting_foreign_sessions()
    -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(10_001);
        let other_user = Uuid::from_u128(10_002);
        let (existing_sid, _) = context
            .sessions
            .create(user, 1, &client_info("existing"))
            .await?;
        let (other_sid, _) = context
            .sessions
            .create(other_user, 1, &client_info("other"))
            .await?;
        let set_key = user_sessions_key(&context.app_name, user);
        let mut stale_members = (10_100..10_200)
            .map(Uuid::from_u128)
            .map(|sid| sid.to_string())
            .collect::<Vec<_>>();
        stale_members.push(other_sid.to_string());
        let mut redis = context.redis.clone();
        let _: i64 = redis::cmd("SADD")
            .arg(&set_key)
            .arg(existing_sid.to_string())
            .arg(stale_members)
            .query_async(&mut redis)
            .await?;

        let (new_sid, _) = context
            .sessions
            .create(user, 1, &client_info("new"))
            .await?;
        let members: Vec<String> = redis::cmd("SMEMBERS")
            .arg(&set_key)
            .query_async(&mut redis)
            .await?;
        assert_eq!(members.len(), 2);
        assert!(members.contains(&existing_sid.to_string()));
        assert!(members.contains(&new_sid.to_string()));
        assert!(context.sessions.get(existing_sid).await?.is_some());
        assert!(context.sessions.get(other_sid).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn the_101st_session_ends_only_the_oldest_session() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(10_003);
        let mut redis = context.redis.clone();
        let mut ids = Vec::with_capacity(MAX_SESSIONS_PER_USER);
        for login_at in 1_i64..=MAX_SESSIONS_PER_USER as i64 {
            let (sid, _) = context
                .sessions
                .create(user, 1, &client_info("session"))
                .await?;
            let _: i64 = redis::cmd("HSET")
                .arg(session_key(&context.app_name, sid))
                .arg("login_at")
                .arg(login_at)
                .query_async(&mut redis)
                .await?;
            ids.push(sid);
        }

        let (new_sid, _) = context
            .sessions
            .create(user, 1, &client_info("new"))
            .await?;
        assert!(context.sessions.get(ids[0]).await?.is_none());
        for sid in ids.iter().skip(1) {
            assert!(context.sessions.get(*sid).await?.is_some());
        }
        assert!(context.sessions.get(new_sid).await?.is_some());
        assert_eq!(
            context.sessions.list(user).await?.len(),
            MAX_SESSIONS_PER_USER
        );
        Ok(())
    }

    #[tokio::test]
    async fn parallel_creates_at_the_limit_never_leave_more_than_one_hundred_sessions() -> TestResult
    {
        let context = context().await?;
        let user = Uuid::from_u128(10_004);
        for _ in 0..MAX_SESSIONS_PER_USER - 1 {
            context
                .sessions
                .create(user, 1, &client_info("session"))
                .await?;
        }

        let mut creates = JoinSet::new();
        for _ in 0..8 {
            let sessions = context.sessions.clone();
            creates.spawn(async move { sessions.create(user, 1, &client_info("parallel")).await });
        }
        while let Some(result) = creates.join_next().await {
            result??;
        }

        assert!(context.sessions.list(user).await?.len() <= MAX_SESSIONS_PER_USER);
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
    async fn get_returns_none_for_missing_or_invalid_session_fields() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(8);
        let (sid, _) = context
            .sessions
            .create(user, 1, &client_info("test"))
            .await?;
        let mut redis = context.redis.clone();
        let key = session_key(&context.app_name, sid);
        let now = now_ms().to_string();
        let valid_values = [
            ("user_id", user.to_string()),
            ("ver", "1".to_owned()),
            ("refresh", "a".repeat(64)),
            ("ip", "127.0.0.1".to_owned()),
            ("user_agent", "test".to_owned()),
            ("login_at", now.clone()),
            ("last_activity", now),
        ];

        for (field, valid_value) in &valid_values {
            redis::cmd("HDEL")
                .arg(&key)
                .arg(field)
                .query_async::<i64>(&mut redis)
                .await?;
            assert!(
                context.sessions.get(sid).await?.is_none(),
                "missing {field} must be treated as an absent session"
            );
            redis::cmd("HSET")
                .arg(&key)
                .arg(field)
                .arg(valid_value)
                .query_async::<i64>(&mut redis)
                .await?;
        }

        let invalid_values = [
            ("user_id", "not-a-uuid".to_owned()),
            ("ver", "not-an-integer".to_owned()),
            ("ver", "-1".to_owned()),
            ("refresh", "not-a-sha256-digest".to_owned()),
            ("ip", "not-an-ip-address".to_owned()),
            ("user_agent", "x".repeat(257)),
            ("login_at", "not-an-integer".to_owned()),
            ("login_at", "-1".to_owned()),
            ("last_activity", "not-an-integer".to_owned()),
            ("last_activity", "-1".to_owned()),
        ];
        for (field, invalid_value) in invalid_values {
            redis::cmd("HSET")
                .arg(&key)
                .arg(field)
                .arg(invalid_value)
                .query_async::<i64>(&mut redis)
                .await?;
            assert!(
                context.sessions.get(sid).await?.is_none(),
                "invalid {field} must be treated as an absent session"
            );
            let Some((_, valid_value)) = valid_values.iter().find(|(name, _)| *name == field)
            else {
                return Err(std::io::Error::other("test field is missing a valid value").into());
            };
            redis::cmd("HSET")
                .arg(&key)
                .arg(field)
                .arg(valid_value)
                .query_async::<i64>(&mut redis)
                .await?;
        }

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
        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(120_000)
            .query_async::<i64>(&mut redis)
            .await?;
        let before_expiry: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        context.sessions.touch(&session).await?;
        let after_expiry: i64 = redis::cmd("PEXPIRETIME")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        let updated: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("last_activity")
            .query_async(&mut redis)
            .await?;
        assert!(before_expiry > 0);
        assert_eq!(
            after_expiry, before_expiry,
            "touch must preserve the absolute session expiry"
        );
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

    #[tokio::test]
    async fn expired_session_cannot_be_restored_by_rotate_touch_or_delete_all() -> TestResult {
        let context = context().await?;
        let user = Uuid::from_u128(10);
        let (sid, refresh) = context
            .sessions
            .create(user, 1, &client_info("test"))
            .await?;
        let session = context
            .sessions
            .get(sid)
            .await?
            .ok_or_else(|| std::io::Error::other("created session was not readable"))?;
        let key = session_key(&context.app_name, sid);
        let set = user_sessions_key(&context.app_name, user);
        let mut redis = context.redis.clone();
        let members: Vec<String> = redis::cmd("SMEMBERS")
            .arg(&set)
            .query_async(&mut redis)
            .await?;
        assert!(members.contains(&sid.to_string()));

        let expire: i64 = redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(25)
            .query_async(&mut redis)
            .await?;
        assert_eq!(expire, 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let exists: i64 = redis::cmd("EXISTS")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert_eq!(exists, 0);

        assert!(matches!(
            context.sessions.rotate(&refresh).await?,
            Rotation::Missing
        ));
        context.sessions.touch(&session).await?;
        let exists: i64 = redis::cmd("EXISTS")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        assert_eq!(exists, 0);

        context.sessions.delete_all(user, Some(sid)).await?;
        let exists: i64 = redis::cmd("EXISTS")
            .arg(&key)
            .query_async(&mut redis)
            .await?;
        let members: Vec<String> = redis::cmd("SMEMBERS")
            .arg(&set)
            .query_async(&mut redis)
            .await?;
        assert_eq!(exists, 0);
        assert!(!members.contains(&sid.to_string()));
        Ok(())
    }
}
