// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The server's settings, read from the command line and the environment.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// How the server was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The server's own domain, e.g. `oob.example.com`. Callback hosts sit
    /// under it, so the label to its left is the correlation token.
    pub domain: String,
    /// The IPv4 address A queries are answered with (where this server runs).
    pub answer_ip: Ipv4Addr,
    /// The secret the polling API requires. Clients send it to read callbacks.
    pub secret: String,
    /// The one address the DNS, HTTP and HTTPS listeners use, or every IPv4
    /// address of the machine (`0.0.0.0`) by default.
    pub bind: IpAddr,
    pub dns_port: u16,
    pub http_port: u16,
    pub https_port: u16,
    /// Where the polling API listens. It is bound to loopback by default so
    /// callbacks are public but the log is not.
    pub poll_addr: SocketAddr,
    /// The most callbacks kept in memory before the oldest fall off.
    pub max_interactions: usize,
}

/// What went wrong while reading the settings.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("--domain is required (the server's own domain, e.g. oob.example.com)")]
    MissingDomain,
    #[error("--answer-ip is required (the public IPv4 address of this server)")]
    MissingAnswerIp,
    #[error("{0} is not a valid value for {1}")]
    BadValue(String, &'static str),
    #[error("{0} needs a value")]
    MissingValue(&'static str),
    #[error("unknown argument {0}")]
    Unknown(String),
    #[error(
        "--poll-addr {0} is not an address; give host:port, such as 127.0.0.1:8666 or [::1]:8666"
    )]
    BadPollAddr(String),
    #[error("the secret must be at least {0} characters; leave it out and aegis-oob makes one")]
    ShortSecret(usize),
}

impl Config {
    /// Reads the settings from `args` (the program name already removed) and
    /// the environment. A missing `--secret` is read from `AEGIS_OOB_SECRET`,
    /// and if that is unset too the caller generates one.
    pub fn from_args<I: IntoIterator<Item = String>>(
        args: I,
        env_secret: Option<String>,
    ) -> Result<Self, ConfigError> {
        let mut domain = None;
        let mut answer_ip = None;
        let mut secret = env_secret;
        let mut bind = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mut dns_port = 53u16;
        let mut http_port = 80u16;
        let mut https_port = 443u16;
        let mut poll_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8666));
        let mut max_interactions = 10_000usize;

        let mut it = args.into_iter();
        while let Some(arg) = it.next() {
            let mut value = |name: &'static str| it.next().ok_or(ConfigError::MissingValue(name));
            match arg.as_str() {
                "--domain" => domain = Some(value("--domain")?.to_ascii_lowercase()),
                "--answer-ip" => {
                    let v = value("--answer-ip")?;
                    answer_ip = Some(
                        v.parse()
                            .map_err(|_| ConfigError::BadValue(v, "--answer-ip"))?,
                    );
                }
                "--secret" => secret = Some(value("--secret")?),
                "--bind" => {
                    let v = value("--bind")?;
                    bind = v.parse().map_err(|_| ConfigError::BadValue(v, "--bind"))?;
                }
                "--dns-port" => dns_port = parse_port(value("--dns-port")?, "--dns-port")?,
                "--http-port" => http_port = parse_port(value("--http-port")?, "--http-port")?,
                "--https-port" => https_port = parse_port(value("--https-port")?, "--https-port")?,
                "--poll-addr" => {
                    let v = value("--poll-addr")?;
                    poll_addr = parse_poll_addr(&v).ok_or(ConfigError::BadPollAddr(v))?;
                }
                "--max-interactions" => {
                    let v = value("--max-interactions")?;
                    max_interactions = v
                        .parse()
                        .map_err(|_| ConfigError::BadValue(v, "--max-interactions"))?;
                }
                other => return Err(ConfigError::Unknown(other.to_string())),
            }
        }

        let secret = secret.filter(|s| !s.is_empty()).unwrap_or_default();
        if !secret.is_empty() && secret.chars().count() < crate::auth::MIN_SECRET {
            return Err(ConfigError::ShortSecret(crate::auth::MIN_SECRET));
        }
        Ok(Self {
            domain: domain.ok_or(ConfigError::MissingDomain)?,
            answer_ip: answer_ip.ok_or(ConfigError::MissingAnswerIp)?,
            secret,
            bind,
            dns_port,
            http_port,
            https_port,
            poll_addr,
            max_interactions: max_interactions.max(1),
        })
    }
}

/// The poll API's address as Aegis accepts it too: `host:port`,
/// `[::1]:port`, `localhost:port`, or the same after `http://`. The poll API
/// speaks plain HTTP, so `https://` is not taken here (Aegis takes it, for a
/// tunnel that adds TLS). Port 0 picks a free port, for tests.
pub fn parse_poll_addr(raw: &str) -> Option<SocketAddr> {
    let text = raw.trim();
    let rest = if text.len() >= 7 && text[..7].eq_ignore_ascii_case("http://") {
        &text[7..]
    } else {
        text
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if let Ok(addr) = rest.parse::<SocketAddr>() {
        return Some(addr);
    }
    let (host, port) = rest.rsplit_once(':')?;
    if !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    Some(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        port.parse::<u16>().ok()?,
    )))
}

/// The poll address as Aegis's Collaborator screen takes it, for the
/// operator to copy.
#[must_use]
pub fn poll_address_for_aegis(addr: SocketAddr) -> String {
    // SocketAddr writes IPv6 in brackets, as a URL needs.
    format!("http://{addr}")
}

fn parse_port(value: String, name: &'static str) -> Result<u16, ConfigError> {
    value
        .parse()
        .map_err(|_| ConfigError::BadValue(value, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn reads_the_required_values() {
        let c = Config::from_args(
            args(&[
                "--domain",
                "Oob.Example",
                "--answer-ip",
                "203.0.113.5",
                "--secret",
                "s3cret-s3cret-s3cret-s3cret-s3cret",
            ]),
            None,
        )
        .unwrap();
        assert_eq!(c.domain, "oob.example");
        assert_eq!(c.answer_ip, Ipv4Addr::new(203, 0, 113, 5));
        assert_eq!(c.secret, "s3cret-s3cret-s3cret-s3cret-s3cret");
        assert_eq!(c.dns_port, 53);
    }

    #[test]
    fn the_secret_falls_back_to_the_environment() {
        let c = Config::from_args(
            args(&["--domain", "oob.example", "--answer-ip", "1.2.3.4"]),
            Some("from-the-environment-from-the-environment".into()),
        )
        .unwrap();
        assert_eq!(c.secret, "from-the-environment-from-the-environment");
    }

    #[test]
    fn a_short_secret_is_refused() {
        let e = Config::from_args(
            args(&[
                "--domain",
                "oob.example",
                "--answer-ip",
                "1.2.3.4",
                "--secret",
                "short",
            ]),
            None,
        )
        .unwrap_err();
        assert!(matches!(e, ConfigError::ShortSecret(32)));
        let e = Config::from_args(
            args(&["--domain", "oob.example", "--answer-ip", "1.2.3.4"]),
            Some("short-env".into()),
        )
        .unwrap_err();
        assert!(matches!(e, ConfigError::ShortSecret(32)));
    }

    #[test]
    fn a_missing_domain_is_an_error() {
        let e = Config::from_args(args(&["--answer-ip", "1.2.3.4"]), None).unwrap_err();
        assert_eq!(e, ConfigError::MissingDomain);
    }

    #[test]
    fn a_bad_ip_is_reported() {
        let e = Config::from_args(
            args(&["--domain", "oob.example", "--answer-ip", "not-an-ip"]),
            None,
        )
        .unwrap_err();
        assert!(matches!(e, ConfigError::BadValue(_, "--answer-ip")));
    }

    #[test]
    fn ports_can_be_overridden_for_testing() {
        let c = Config::from_args(
            args(&[
                "--domain",
                "oob.example",
                "--answer-ip",
                "1.2.3.4",
                "--dns-port",
                "15353",
                "--http-port",
                "18080",
                "--https-port",
                "18443",
                "--poll-addr",
                "127.0.0.1:0",
            ]),
            None,
        )
        .unwrap();
        assert_eq!(c.dns_port, 15353);
        assert_eq!(c.http_port, 18080);
        assert_eq!(c.https_port, 18443);
        assert_eq!(c.poll_addr.port(), 0);
    }

    /// Owner test 0.12.0: the callback ports can keep to one address.
    #[test]
    fn the_callback_ports_can_be_kept_to_one_address() {
        let with = |bind: &[&str]| {
            let base = args(&["--domain", "oob.example", "--answer-ip", "1.2.3.4"]);
            Config::from_args(base.into_iter().chain(args(bind)), None)
        };
        assert!(with(&[]).unwrap().bind.is_unspecified());
        for ip in ["203.0.113.5", "2001:db8::5"] {
            assert_eq!(with(&["--bind", ip]).unwrap().bind.to_string(), ip);
        }
        for bad in ["eth0", "127.0.0.1:53", ""] {
            assert_eq!(
                with(&["--bind", bad]).unwrap_err(),
                ConfigError::BadValue(bad.to_owned(), "--bind")
            );
        }
        assert_eq!(
            with(&["--bind"]).unwrap_err(),
            ConfigError::MissingValue("--bind")
        );
    }

    #[test]
    fn an_unknown_argument_is_reported() {
        let e = Config::from_args(args(&["--nope"]), None).unwrap_err();
        assert_eq!(e, ConfigError::Unknown("--nope".into()));
    }

    /// F-05: the same forms Aegis's Collaborator screen takes.
    #[test]
    fn the_poll_address_takes_the_forms_aegis_takes() {
        for (raw, want) in [
            ("127.0.0.1:8666", "127.0.0.1:8666"),
            ("http://127.0.0.1:8899/", "127.0.0.1:8899"),
            ("[::1]:8666", "[::1]:8666"),
            ("HTTP://[::1]:8666", "[::1]:8666"),
            ("localhost:8666", "127.0.0.1:8666"),
            ("127.0.0.1:0", "127.0.0.1:0"),
        ] {
            assert_eq!(
                parse_poll_addr(raw).map(|a| a.to_string()).as_deref(),
                Some(want),
                "{raw}"
            );
        }
        for raw in [
            "127.0.0.1",
            "::1:8666",
            "https://127.0.0.1:8666",
            "host.test:80",
            "127.0.0.1:x",
        ] {
            assert_eq!(parse_poll_addr(raw), None, "{raw}");
        }
        let e = Config::from_args(
            args(&[
                "--domain",
                "d",
                "--answer-ip",
                "1.2.3.4",
                "--poll-addr",
                "nope",
            ]),
            None,
        )
        .unwrap_err();
        assert_eq!(e, ConfigError::BadPollAddr("nope".into()));
        assert_eq!(
            poll_address_for_aegis("[::1]:8666".parse().unwrap()),
            "http://[::1]:8666"
        );
        assert_eq!(
            poll_address_for_aegis("127.0.0.1:8666".parse().unwrap()),
            "http://127.0.0.1:8666"
        );
    }
}
