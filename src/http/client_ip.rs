use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{HeaderMap, HeaderName, request::Parts};
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;

use crate::http::error::Error;
use crate::http::extract::{request_log_id, with_request_log_id};
use crate::http::guard::Authenticator;

pub(crate) struct ClientIp(pub(crate) IpAddr);

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let id = request_log_id(&parts.headers);
        with_request_log_id(id, async {
            let peer = parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(peer)| peer.ip())
                .ok_or_else(|| internal("connection information is missing"))?;
            let authenticator = parts
                .extensions
                .get::<Arc<Authenticator>>()
                .ok_or_else(|| internal("auth layer is missing"))?;
            Ok::<ClientIp, Error>(ClientIp(resolve_client_ip(
                peer,
                &authenticator.trusted_proxies,
                &parts.headers,
            )))
        })
        .await
        .map_err(IntoResponse::into_response)
    }
}

fn resolve_client_ip(peer: IpAddr, proxies: &[IpNet], headers: &HeaderMap) -> IpAddr {
    let mut client = normalize(peer);
    if !trusted(client, proxies) {
        return client;
    }

    let values: Vec<_> = headers.get_all(X_FORWARDED_FOR).iter().collect();
    for value in values.into_iter().rev() {
        let Ok(value) = value.to_str() else {
            break;
        };
        for entry in value.split(',').rev() {
            if !trusted(client, proxies) {
                return normalize(client);
            }
            let Ok(next) = entry.trim().parse::<IpAddr>() else {
                return normalize(client);
            };
            client = normalize(next);
        }
    }
    normalize(client)
}

fn trusted(ip: IpAddr, proxies: &[IpNet]) -> bool {
    let ip = normalize(ip);
    proxies.iter().any(|proxy| match (ip, proxy) {
        (IpAddr::V4(ip), IpNet::V4(proxy)) => proxy.contains(&ip),
        (IpAddr::V6(ip), IpNet::V6(proxy)) => proxy.contains(&ip),
        _ => false,
    })
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
    }
}

fn internal(message: &'static str) -> Error {
    Error::Internal(Box::new(std::io::Error::other(message)))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use axum::body::Body;
    use axum::extract::{ConnectInfo, FromRequestParts};
    use axum::http::{HeaderMap, HeaderValue, Request};
    use ipnet::IpNet;

    use super::{ClientIp, X_FORWARDED_FOR, resolve_client_ip};

    fn ip(value: &str) -> IpAddr {
        value
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    fn networks(values: &[&str]) -> Vec<IpNet> {
        values
            .iter()
            .filter_map(|value| value.parse::<IpNet>().ok())
            .collect()
    }

    #[test]
    fn ignores_forwarded_headers_from_untrusted_peers() {
        let peer = ip("192.0.2.1");
        let mut headers = HeaderMap::new();
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("198.51.100.9"));

        assert_eq!(
            resolve_client_ip(peer, &networks(&["10.0.0.1/32"]), &headers),
            peer
        );
    }

    #[test]
    fn walks_forwarded_addresses_from_right_and_uses_leftmost_trusted_address() {
        let peer = ip("10.0.0.1");
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("198.51.100.9, 10.0.0.2"),
        );
        let proxies = networks(&["10.0.0.1/32", "10.0.0.2/32"]);

        assert_eq!(
            resolve_client_ip(peer, &proxies, &headers),
            ip("198.51.100.9")
        );

        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("10.0.0.2, 10.0.0.1"),
        );
        assert_eq!(resolve_client_ip(peer, &proxies, &headers), ip("10.0.0.2"));
    }

    #[test]
    fn broken_entries_stop_at_the_last_valid_address_and_headers_are_combined() {
        let peer = ip("10.0.0.1");
        let proxies = networks(&["10.0.0.1/32", "10.0.0.2/32"]);
        for broken in [", 10.0.0.2", "10.0.0.2:80, 10.0.0.2", "invalid, 10.0.0.2"] {
            let mut headers = HeaderMap::new();
            headers.insert(X_FORWARDED_FOR, HeaderValue::from_static(broken));
            assert_eq!(resolve_client_ip(peer, &proxies, &headers), ip("10.0.0.2"));
        }

        let mut headers = HeaderMap::new();
        headers.append(X_FORWARDED_FOR, HeaderValue::from_static("invalid"));
        headers.append(X_FORWARDED_FOR, HeaderValue::from_static("10.0.0.2"));
        assert_eq!(resolve_client_ip(peer, &proxies, &headers), ip("10.0.0.2"));
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6_before_proxy_checks_and_returning_ip() {
        let peer = ip("::ffff:10.0.0.1");
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("::ffff:198.51.100.9"),
        );

        assert_eq!(
            resolve_client_ip(peer, &networks(&["10.0.0.1/32"]), &headers),
            ip("198.51.100.9")
        );
    }

    #[test]
    fn non_text_forwarded_values_stop_at_the_last_valid_address() {
        let peer = ip("10.0.0.1");
        let non_text = HeaderValue::from_bytes(&[0xff])
            .unwrap_or_else(|_| HeaderValue::from_static("invalid"));
        assert!(non_text.to_str().is_err());
        let mut headers = HeaderMap::new();
        headers.append(X_FORWARDED_FOR, non_text);
        headers.append(X_FORWARDED_FOR, HeaderValue::from_static("10.0.0.2"));

        assert_eq!(
            resolve_client_ip(peer, &networks(&["10.0.0.1/32", "10.0.0.2/32"]), &headers),
            ip("10.0.0.2")
        );
    }

    #[tokio::test]
    async fn missing_peer_or_authenticator_rejects_client_ip_extraction() {
        let request = Request::new(Body::empty());
        let (mut parts, _) = request.into_parts();
        let result = ClientIp::from_request_parts(&mut parts, &()).await;
        assert!(result.is_err());
        if let Err(response) = result {
            assert_eq!(
                response.status(),
                axum::http::StatusCode::INTERNAL_SERVER_ERROR
            );
        }

        parts
            .extensions
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4242))));
        let result = ClientIp::from_request_parts(&mut parts, &()).await;
        assert!(result.is_err());
        if let Err(response) = result {
            assert_eq!(
                response.status(),
                axum::http::StatusCode::INTERNAL_SERVER_ERROR
            );
        }
    }
}
