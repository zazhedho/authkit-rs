use std::time::Duration;

use ipnet::IpNet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registration {
    Closed,
    Open,
    OpenWithOtp,
}

#[derive(Clone)]
pub struct Limits {
    pub pair_failures: u32,
    pub pair_window: Duration,
    pub pair_block: Duration,
    pub email_failures: u32,
    pub email_window: Duration,
    pub email_max_delay: Duration,
    pub register_per_minute: u32,
    pub auth_per_minute: u32,
}

#[derive(Clone)]
pub struct Config {
    pub app_name: String,
    pub jwt_secret: String,
    pub registration: Registration,
    pub password_reset_url: Option<String>,
    pub web_origin: Option<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub access_ttl: Duration,
    pub refresh_ttl: Duration,
    pub session_max_ttl: Duration,
    pub otp_ttl: Duration,
    pub reset_ttl: Duration,
    pub resend_cooldown: Duration,
    pub limits: Limits,
}

impl Config {
    pub fn new(app_name: impl Into<String>, jwt_secret: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            jwt_secret: jwt_secret.into(),
            registration: Registration::OpenWithOtp,
            password_reset_url: None,
            web_origin: None,
            trusted_proxies: Vec::new(),
            access_ttl: Duration::from_secs(15 * 60),
            refresh_ttl: Duration::from_secs(7 * 24 * 60 * 60),
            session_max_ttl: Duration::from_secs(30 * 24 * 60 * 60),
            otp_ttl: Duration::from_secs(5 * 60),
            reset_ttl: Duration::from_secs(15 * 60),
            resend_cooldown: Duration::from_secs(60),
            limits: Limits {
                pair_failures: 5,
                pair_window: Duration::from_secs(60),
                pair_block: Duration::from_secs(5 * 60),
                email_failures: 5,
                email_window: Duration::from_secs(15 * 60),
                email_max_delay: Duration::from_secs(60),
                register_per_minute: 5,
                auth_per_minute: 30,
            },
        }
    }
}
