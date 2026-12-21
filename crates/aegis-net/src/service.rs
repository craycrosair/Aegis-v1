// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Requests to services the operator configured for Aegis itself, such as an
//! AI model server. This is not target traffic: no project scope applies, no
//! history is recorded, and nothing a target or a model says can choose the
//! endpoint. The endpoint comes from the operator's settings only.
//!
//! The address rules are narrower than a browser's:
//!
//! - plain `http` only to loopback or private (LAN) addresses, so a key or a
//!   prompt never crosses the internet unencrypted;
//! - `https` to any routable address, with standard certificate verification;
//! - never an unspecified, multicast or reserved address, and never one of
//!   Aegis's own listeners (the proxy), so a model server URL cannot loop
//!   requests back into the interception path.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use aegis_model::Scheme;
use aegis_scope::{AddressClass, Destination, Host, classify};
use http_body_util::{BodyExt, Full};
use hyper::{Method, body::Bytes, header};
use hyper_util::rt::TokioIo;

use crate::{
    CONNECT_TIMEOUT, Driver, Egress, MAX_HEAD_BYTES, MAX_HEADERS, NetError, Stream, dial, tls,
};

/// The two methods a service call may use.
/// Headers a caller may not set.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-connection",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceMethod {
    /// Reads, such as listing the models a server offers.
    Get,
    Post,
}

/// One request to a service endpoint.
pub struct ServiceCall {
    pub method: ServiceMethod,
    /// An absolute `http` or `https` URL from the operator's settings.
    pub url: String,
    /// Extra headers, such as `content-type` and an authorisation header.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Deadline for the whole call, connection to last byte.
    pub timeout: Duration,
    /// Bytes of response body kept; the rest is refused, not truncated.
    pub max_response: usize,
    /// Addresses this call must not connect to, checked on the very
    /// addresses that are dialled. A callback server's poll (ADR-0038) uses
    /// it so the secret never reaches a target or leaves this machine.
    pub refuse: Option<RefuseAddress>,
}

/// Says why an address must not be used for a call, or nothing.
pub type RefuseAddress = std::sync::Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>;

/// Headers can hold an API key, so they are not printed.
impl std::fmt::Debug for ServiceCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceCall")
            .field("url", &self.url)
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// What a service answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceReply {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Why a service endpoint is refused before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    #[error("the endpoint is not an absolute http or https URL")]
    Url,
    #[error("plain http is only allowed to this machine or the local network; use https for {0}")]
    PlainHttpToPublic(String),
    #[error("the endpoint resolves to a {0} address, which is never used")]
    Unusable(&'static str),
    #[error("the endpoint is one of Aegis's own listeners")]
    OwnListener,
    #[error("the endpoint did not resolve to any address")]
    NoAddress,
    #[error("the endpoint resolves to {0}")]
    Refused(String),
}

/// Checks resolved addresses against the endpoint rules in the module docs.
/// Every address must pass, so a name with one bad answer is refused whole.
pub fn check_addresses(
    scheme: Scheme,
    host: &str,
    addresses: &[SocketAddr],
    own_listeners: &[SocketAddr],
) -> Result<(), EndpointError> {
    if addresses.is_empty() {
        return Err(EndpointError::NoAddress);
    }
    for address in addresses {
        let ip = address.ip().to_canonical();
        let class = classify(ip);
        if class.never_allowed() || class == AddressClass::LinkLocal {
            return Err(EndpointError::Unusable(class.describe()));
        }
        if own_listeners.iter().any(|own| {
            own.port() == address.port() && (own.ip() == ip || own.ip().is_unspecified())
        }) {
            return Err(EndpointError::OwnListener);
        }
        if scheme == Scheme::Http
            && !matches!(class, AddressClass::Loopback | AddressClass::Private)
        {
            return Err(EndpointError::PlainHttpToPublic(host.to_owned()));
        }
    }
    Ok(())
}

impl Egress {
    /// Sends one request to an operator-configured service and returns the
    /// whole response. Connections are not reused.
    pub async fn service_call(&self, call: ServiceCall) -> Result<ServiceReply, NetError> {
        let deadline = call.timeout;
        tokio::time::timeout(deadline, self.service_now(call))
            .await
            .unwrap_or(Err(NetError::Timeout))
    }

    /// Resolves an operator-configured service's address and applies every
    /// check `service_call` applies before it connects (the endpoint rules
    /// and the caller's own refusals), without connecting. For telling the
    /// operator at once that a configured address will be refused; the call
    /// itself checks again on the addresses it dials.
    pub async fn service_check(
        &self,
        url: &str,
        refuse: Option<&RefuseAddress>,
        timeout: Duration,
    ) -> Result<(), NetError> {
        tokio::time::timeout(timeout, self.service_addresses(url, refuse))
            .await
            .unwrap_or(Err(NetError::Timeout))
            .map(|_| ())
    }

    async fn service_addresses(
        &self,
        url: &str,
        refuse: Option<&RefuseAddress>,
    ) -> Result<(Destination, Vec<SocketAddr>), NetError> {
        let destination =
            Destination::parse(url).map_err(|_| NetError::Endpoint(EndpointError::Url))?;
        let port = destination.port();
        let ips: Vec<IpAddr> = match destination.host() {
            Host::Ip(ip) => vec![*ip],
            Host::Domain(name) => self
                .resolver
                .resolve(name, port)
                .await
                .map_err(|_| NetError::Resolve)?,
        };
        let addresses: Vec<SocketAddr> = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip.to_canonical(), port))
            .collect();
        let host_text = destination.authority();
        check_addresses(
            destination.scheme(),
            &host_text,
            &addresses,
            &self.own_listeners(),
        )
        .map_err(NetError::Endpoint)?;
        // The caller's own refusals, on the same addresses that are dialled,
        // so an answer that changes between a check and the connection
        // cannot slip through.
        if let Some(refuse) = refuse {
            for address in &addresses {
                if let Some(reason) = refuse(address.ip()) {
                    return Err(NetError::Endpoint(EndpointError::Refused(reason)));
                }
            }
        }
        Ok((destination, addresses))
    }

    async fn service_now(&self, call: ServiceCall) -> Result<ServiceReply, NetError> {
        let (destination, addresses) = self
            .service_addresses(&call.url, call.refuse.as_ref())
            .await?;

        let (tcp, _connected) = dial::connect_service(&addresses, CONNECT_TIMEOUT)
            .await
            .map_err(|_| NetError::Connect)?;
        let stream: Box<dyn Stream> = match destination.scheme() {
            Scheme::Http => Box::new(tcp),
            Scheme::Https => {
                Box::new(tls::handshake(self.tls.clone(), destination.host(), tcp).await?)
            }
        };
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_headers(MAX_HEADERS)
            .max_buf_size(MAX_HEAD_BYTES)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| NetError::Http)?;
        let _driver = Driver(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let mut request = hyper::Request::builder()
            .method(match call.method {
                ServiceMethod::Get => Method::GET,
                ServiceMethod::Post => Method::POST,
            })
            .uri(destination.request_target())
            .header(header::HOST, destination.authority())
            .header(header::USER_AGENT, "Aegis")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONNECTION, "close");
        for (name, value) in &call.headers {
            // Framing and routing headers come from Aegis alone.
            if RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
                return Err(NetError::InvalidRequest);
            }
            request = request.header(name.as_str(), value.as_str());
        }
        let request = request
            .body(Full::new(Bytes::from(call.body)))
            .map_err(|_| NetError::InvalidRequest)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| NetError::Http)?;
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut incoming = response.into_body();
        let mut body = Vec::new();
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|_| NetError::Http)?;
            if let Some(data) = frame.data_ref() {
                if body.len() + data.len() > call.max_response {
                    return Err(NetError::ResponseTooLarge);
                }
                body.extend_from_slice(data);
            }
        }
        Ok(ServiceReply {
            status,
            content_type,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn plain_http_is_for_this_machine_and_the_lan_only() {
        assert!(check_addresses(Scheme::Http, "h", &[at("127.0.0.1:11434")], &[]).is_ok());
        assert!(check_addresses(Scheme::Http, "h", &[at("[::1]:11434")], &[]).is_ok());
        assert!(check_addresses(Scheme::Http, "h", &[at("192.168.1.20:11434")], &[]).is_ok());
        assert_eq!(
            check_addresses(Scheme::Http, "api.example", &[at("93.184.216.34:80")], &[]),
            Err(EndpointError::PlainHttpToPublic("api.example".to_owned()))
        );
        // One public answer among private ones refuses the whole name.
        assert!(
            check_addresses(
                Scheme::Http,
                "h",
                &[at("10.0.0.2:80"), at("93.184.216.34:80")],
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn https_may_go_anywhere_routable() {
        assert!(check_addresses(Scheme::Https, "h", &[at("93.184.216.34:443")], &[]).is_ok());
        assert!(check_addresses(Scheme::Https, "h", &[at("127.0.0.1:8443")], &[]).is_ok());
    }

    #[test]
    fn unusable_addresses_and_own_listeners_are_refused() {
        for bad in ["0.0.0.0:80", "224.0.0.1:80", "169.254.169.254:80"] {
            assert!(matches!(
                check_addresses(Scheme::Https, "h", &[at(bad)], &[]),
                Err(EndpointError::Unusable(_))
            ));
        }
        assert_eq!(
            check_addresses(
                Scheme::Http,
                "h",
                &[at("127.0.0.1:8080")],
                &[at("127.0.0.1:8080")]
            ),
            Err(EndpointError::OwnListener)
        );
        assert_eq!(
            check_addresses(Scheme::Http, "h", &[], &[]),
            Err(EndpointError::NoAddress)
        );
    }
}
