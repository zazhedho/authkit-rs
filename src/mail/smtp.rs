use std::{net::IpAddr, time::Duration};

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    message::{Mailbox, Message, MultiPart},
    transport::smtp::{Error as SmtpError, authentication::Credentials},
};
use uuid::Uuid;

use super::{MailError, Mailer};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SmtpTls {
    StartTls,
    Tls,
    None,
}

pub struct SmtpOptions {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from: String,
    pub tls: SmtpTls,
    pub app_name: String,
}

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    app_name: String,
}

impl SmtpMailer {
    pub fn new(options: SmtpOptions) -> Result<Self, MailError> {
        let from = options
            .from
            .parse::<Mailbox>()
            .map_err(|_| MailError::new("invalid email address"))?;
        if options.app_name.chars().any(char::is_control)
            || options.host.trim().is_empty()
            || options.port == 0
        {
            return Err(MailError::new("invalid SMTP configuration"));
        }
        if matches!(options.tls, SmtpTls::None) && !is_loopback(&options.host) {
            tracing::warn!(
                "Plaintext SMTP can expose OTP codes and password reset links on the network"
            );
        }
        let credentials = match (options.username, options.password) {
            (Some(username), Some(password)) => {
                if matches!(options.tls, SmtpTls::None) && !is_loopback(&options.host) {
                    return Err(MailError::new("SMTP credentials require TLS"));
                }
                Some(Credentials::new(username, password))
            }
            (None, None) => None,
            _ => return Err(MailError::new("invalid SMTP configuration")),
        };

        let builder = match options.tls {
            SmtpTls::StartTls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&options.host)
            }
            SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&options.host),
            SmtpTls::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
                options.host,
            )),
        }
        .map_err(|_| MailError::new("invalid SMTP configuration"))?
        .port(options.port)
        .timeout(Some(Duration::from_secs(10)));
        let builder = match credentials {
            Some(credentials) => builder.credentials(credentials),
            None => builder,
        };

        Ok(Self {
            transport: builder.build(),
            from,
            app_name: options.app_name,
        })
    }

    async fn send(
        &self,
        to: &str,
        subject: &'static str,
        text: String,
        html: String,
    ) -> Result<(), MailError> {
        let to = to
            .parse::<Mailbox>()
            .map_err(|_| MailError::new("invalid email address"))?;
        let message = Message::builder()
            .message_id(Some(format!("<{}@authkit.invalid>", Uuid::new_v4())))
            .from(self.from.clone())
            .to(to)
            .subject(subject)
            .multipart(MultiPart::alternative_plain_html(text, html))
            .map_err(|_| MailError::new("mail message could not be built"))?;
        self.transport.send(message).await.map_err(smtp_error)?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl Mailer for SmtpMailer {
    async fn send_otp(&self, to: &str, code: &str, ttl: Duration) -> Result<(), MailError> {
        let expires = lifetime(ttl);
        let text = format!(
            "Hello from {}.\n\nYour verification code is {code}. It expires in {expires}.\n",
            self.app_name
        );
        let html = format!(
            "<html><body><p>Hello from <strong>{}</strong>.</p><p>Your verification code is <strong>{}</strong>.</p><p>This code expires in {expires}.</p></body></html>",
            escape_html(&self.app_name),
            escape_html(code)
        );
        self.send(to, "Your verification code", text, html).await
    }

    async fn send_password_reset(
        &self,
        to: &str,
        link: &str,
        ttl: Duration,
    ) -> Result<(), MailError> {
        let expires = lifetime(ttl);
        let text = format!(
            "Hello from {}.\n\nReset your password using this link: {link}\nThis link expires in {expires}.\n",
            self.app_name
        );
        let escaped_link = escape_html(link);
        let html = format!(
            "<html><body><p>Hello from <strong>{}</strong>.</p><p>Reset your password using <a href=\"{escaped_link}\">{escaped_link}</a>.</p><p>This link expires in {expires}.</p></body></html>",
            escape_html(&self.app_name)
        );
        self.send(to, "Reset your password", text, html).await
    }
}

fn lifetime(ttl: Duration) -> String {
    let minutes = (ttl.as_secs() / 60).max(1);
    if minutes == 1 {
        "1 minute".to_owned()
    } else {
        format!("{minutes} minutes")
    }
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        escaped.push_str(match character {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&#39;",
            _ => {
                escaped.push(character);
                continue;
            }
        });
    }
    escaped
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn smtp_error(error: SmtpError) -> MailError {
    if error.is_timeout() {
        MailError::new("SMTP request timed out")
    } else if error.is_tls() {
        MailError::new("SMTP TLS failed")
    } else if matches!(
        error.status().map(u16::from),
        Some(454 | 530 | 534 | 535 | 538)
    ) {
        MailError::new("SMTP authentication failed")
    } else if error.is_transient() || error.is_permanent() {
        MailError::new("SMTP rejected the message")
    } else {
        MailError::new("SMTP connection failed")
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, BufRead, BufReader, Write},
        net::{SocketAddr, TcpListener},
        thread,
        time::Duration,
    };

    use super::{SmtpMailer, SmtpOptions, SmtpTls, lifetime};
    use crate::mail::Mailer;

    fn options(host: String, port: u16, tls: SmtpTls) -> SmtpOptions {
        SmtpOptions {
            host,
            port,
            username: None,
            password: None,
            from: "Authkit <no-reply@example.test>".to_owned(),
            tls,
            app_name: "Authkit".to_owned(),
        }
    }

    fn server(
        starttls: bool,
        reject_recipient: bool,
    ) -> io::Result<(SocketAddr, thread::JoinHandle<io::Result<String>>)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.write_all(b"220 local test server\r\n")?;
            let reader_stream = stream.try_clone()?;
            let mut reader = BufReader::new(reader_stream);
            let mut transcript = String::new();
            let mut in_data = false;

            loop {
                let mut line = String::new();
                if reader.read_line(&mut line)? == 0 {
                    break;
                }
                transcript.push_str(&line);
                if in_data {
                    if line == ".\r\n" {
                        stream.write_all(b"250 queued\r\n")?;
                        break;
                    }
                    continue;
                }
                if line.starts_with("EHLO ") {
                    let response = if starttls {
                        b"250-local test\r\n250 STARTTLS\r\n".as_slice()
                    } else {
                        b"250 local test\r\n".as_slice()
                    };
                    stream.write_all(response)?;
                } else if line.starts_with("MAIL FROM:") {
                    stream.write_all(b"250 accepted\r\n")?;
                } else if line.starts_with("RCPT TO:") {
                    if reject_recipient {
                        stream.write_all(b"550 recipient rejected\r\n")?;
                        break;
                    }
                    stream.write_all(b"250 accepted\r\n")?;
                } else if line == "DATA\r\n" {
                    stream.write_all(b"354 send message\r\n")?;
                    in_data = true;
                } else if line == "STARTTLS\r\n" {
                    stream.write_all(b"454 TLS unavailable\r\n")?;
                    break;
                } else if line == "QUIT\r\n" {
                    stream.write_all(b"221 bye\r\n")?;
                    break;
                } else {
                    stream.write_all(b"500 unexpected command\r\n")?;
                    break;
                }
            }
            Ok(transcript)
        });
        Ok((address, handle))
    }

    fn transcript(handle: thread::JoinHandle<io::Result<String>>) -> io::Result<String> {
        match handle.join() {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("SMTP test server panicked")),
        }
    }

    #[tokio::test]
    async fn no_tls_sends_plain_text_and_escaped_html() -> Result<(), Box<dyn std::error::Error>> {
        let (address, server) = server(false, false)?;
        let mut options = options(address.ip().to_string(), address.port(), SmtpTls::None);
        options.app_name = "<b>Atlas & Co</b>".to_owned();
        let mailer = SmtpMailer::new(options)?;

        mailer
            .send_otp("person@example.test", "123456", Duration::from_secs(119))
            .await?;
        let message = transcript(server)?;

        assert!(message.contains("123456"));
        assert!(message.contains("<b>Atlas & Co</b>"));
        assert!(message.contains("&lt;b&gt;Atlas &amp; Co&lt;/b&gt;"));
        assert!(message.contains("1 minute"));
        assert!(message.contains("Content-Type: text/plain"));
        assert!(message.contains("Content-Type: text/html"));
        assert!(message.contains("@authkit.invalid"));
        Ok(())
    }

    #[tokio::test]
    async fn starttls_fails_before_credentials_or_message_data_are_sent()
    -> Result<(), Box<dyn std::error::Error>> {
        let (address, server) = server(false, false)?;
        let mut options = options(address.ip().to_string(), address.port(), SmtpTls::StartTls);
        options.username = Some("smtp-user-secret".to_owned());
        options.password = Some("smtp-password-secret".to_owned());
        let mailer = SmtpMailer::new(options)?;
        let error = match mailer
            .send_otp(
                "person-secret@example.test",
                "otp-secret",
                Duration::from_secs(300),
            )
            .await
        {
            Ok(()) => return Err(io::Error::other("missing STARTTLS was accepted").into()),
            Err(error) => error,
        };
        let transcript = transcript(server)?;

        assert!(!transcript.contains("smtp-user-secret"));
        assert!(!transcript.contains("smtp-password-secret"));
        assert!(!transcript.contains("person-secret@example.test"));
        assert!(!transcript.contains("otp-secret"));
        let debug = format!("{error:?}");
        let display = error.to_string();
        for secret in [
            "smtp-password-secret",
            "otp-secret",
            "person-secret@example.test",
        ] {
            assert!(!debug.contains(secret));
            assert!(!display.contains(secret));
        }
        Ok(())
    }

    #[tokio::test]
    async fn password_reset_link_is_escaped_in_html_text_and_attribute()
    -> Result<(), Box<dyn std::error::Error>> {
        let (address, server) = server(false, false)?;
        let mailer = SmtpMailer::new(options(
            address.ip().to_string(),
            address.port(),
            SmtpTls::None,
        ))?;
        let link = "https://example.test/reset?a=1&b=\"<tag>\"";
        mailer
            .send_password_reset("person@example.test", link, Duration::from_secs(120))
            .await?;
        let message = transcript(server)?;
        let message = message.replace("=\r\n", "").replace("=3D", "=");

        assert!(message.contains(link));
        assert!(
            message
                .contains("href=\"https://example.test/reset?a=1&amp;b=&quot;&lt;tag&gt;&quot;\"")
        );
        assert!(message.contains("2 minutes"));
        Ok(())
    }

    #[tokio::test]
    async fn failed_password_reset_does_not_expose_link_or_recipient()
    -> Result<(), Box<dyn std::error::Error>> {
        let (address, server) = server(false, true)?;
        let mailer = SmtpMailer::new(options(
            address.ip().to_string(),
            address.port(),
            SmtpTls::None,
        ))?;
        let recipient = "reset-recipient@example.test";
        let link = "https://example.test/reset?token=reset-token-secret";
        let error = match mailer
            .send_password_reset(recipient, link, Duration::from_secs(900))
            .await
        {
            Ok(()) => return Err(io::Error::other("recipient rejection was accepted").into()),
            Err(error) => error,
        };
        let transcript = transcript(server)?;
        let debug = format!("{error:?}");
        let display = error.to_string();

        assert!(transcript.contains(recipient));
        assert!(!transcript.contains(link));
        for secret in [recipient, link] {
            assert!(!debug.contains(secret));
            assert!(!display.contains(secret));
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_invalid_or_unsafe_smtp_options() {
        let mut invalid_from = options("localhost".to_owned(), 25, SmtpTls::None);
        invalid_from.from = "not-an-address".to_owned();
        assert!(SmtpMailer::new(invalid_from).is_err());

        let mut invalid_name = options("localhost".to_owned(), 25, SmtpTls::None);
        invalid_name.app_name = "Authkit\r\nBcc: victim@example.test".to_owned();
        assert!(SmtpMailer::new(invalid_name).is_err());

        let mut unpaired_credentials = options("localhost".to_owned(), 25, SmtpTls::None);
        unpaired_credentials.username = Some("user".to_owned());
        assert!(SmtpMailer::new(unpaired_credentials).is_err());

        let mut insecure_credentials = options("smtp.example.test".to_owned(), 25, SmtpTls::None);
        insecure_credentials.username = Some("user".to_owned());
        insecure_credentials.password = Some("password".to_owned());
        assert!(SmtpMailer::new(insecure_credentials).is_err());

        for host in ["localhost", "127.3.4.5", "::1"] {
            let mut loopback_credentials = options(host.to_owned(), 25, SmtpTls::None);
            loopback_credentials.username = Some("user".to_owned());
            loopback_credentials.password = Some("password".to_owned());
            assert!(SmtpMailer::new(loopback_credentials).is_ok());
        }
    }

    #[test]
    fn lifetime_is_whole_minutes_with_a_one_minute_floor() {
        assert_eq!(lifetime(Duration::ZERO), "1 minute");
        assert_eq!(lifetime(Duration::from_secs(119)), "1 minute");
        assert_eq!(lifetime(Duration::from_secs(120)), "2 minutes");
    }
}
