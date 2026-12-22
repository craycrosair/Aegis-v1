// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The `aegis-oob` command: run the out-of-band callback server.

// This is an operator-run command-line tool, not app code: printing its usage
// and fatal startup errors to the console is the expected behaviour.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;
use std::sync::Arc;

use aegis_oob::store::Interactions;
use aegis_oob::{Config, server, tls};

const USAGE: &str = "\
aegis-oob — self-hosted out-of-band callback server for Aegis

USAGE:
    aegis-oob --domain <DOMAIN> --answer-ip <IPV4> [options]

REQUIRED:
    --domain <DOMAIN>       This server's own domain, e.g. oob.example.com.
                            Callback hosts sit under it.
    --answer-ip <IPV4>      The public IPv4 address of this server; A queries
                            are answered with it.

OPTIONS:
    --secret <SECRET>       Secret the polling API requires, at least 32
                            characters. If omitted, the AEGIS_OOB_SECRET
                            environment variable is used, and if that is unset
                            a random one is made and printed once to standard
                            output (never to the log). It is never sent over
                            the connection: clients answer a challenge.
    --bind <IP>             The one address the DNS, HTTP and HTTPS ports
                            listen on, without a port. By default they listen
                            on every IPv4 address of this machine, private
                            networks included. Not the polling API, which has
                            --poll-addr.
    --dns-port <PORT>       UDP DNS port (default 53).
    --http-port <PORT>      TCP HTTP port (default 80).
    --https-port <PORT>     TCP HTTPS port (default 443).
    --poll-addr <ADDR>      Address for the loopback polling API, as
                            host:port, [::1]:port or http://host:port
                            (default 127.0.0.1:8666). Aegis's Collaborator
                            screen takes the same forms; the address to
                            paste there is printed when the server starts.
    --max-interactions <N>  Callbacks kept in memory (default 10000).
    -h, --help              Show this help.
    -V, --version           Print the version and exit.

Deploy this on a host whose domain's authoritative name server is this
server (an NS record delegating <DOMAIN> here), so a target's lookup of any
name under <DOMAIN> reaches it. The polling API stays on loopback; reach it
over an SSH tunnel or a private network from Aegis.";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::INFO)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if asks_for_version(&args) {
        println!("{}", version_line());
        return ExitCode::SUCCESS;
    }

    let env_secret = std::env::var("AEGIS_OOB_SECRET").ok();
    let mut config = match Config::from_args(args, env_secret) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("aegis-oob: {e}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    if config.secret.is_empty() {
        // 244 random bits. Shown once on standard output for the operator to
        // copy into Aegis; it does not go to the log, and nothing keeps it.
        config.secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        println!(
            "aegis-oob: no secret was given, so this one was made for this run. Enter it in Aegis (Collaborator, Poll secret); it is not shown again:\n{}",
            config.secret
        );
    }

    let tls = match tls::server_config(&config.domain) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("aegis-oob: {e}");
            return ExitCode::FAILURE;
        }
    };

    let bound = match server::bind(&config).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("aegis-oob: could not bind a listener: {e}");
            eprintln!("(the default DNS/HTTP/HTTPS ports need root; pass --dns-port etc. to test)");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        domain = %config.domain,
        answer_ip = %config.answer_ip,
        dns = %bound.addrs.dns,
        http = %bound.addrs.http,
        https = %bound.addrs.https,
        poll = %bound.addrs.poll,
        "aegis-oob listening",
    );

    // The one line the operator copies into Aegis (Collaborator, Poll
    // address). Not secret, so it is printed every start.
    println!(
        "aegis-oob: poll address for Aegis: {}",
        aegis_oob::config::poll_address_for_aegis(bound.addrs.poll)
    );
    if !bound.addrs.poll.ip().is_loopback() {
        println!(
            "aegis-oob: the poll API is not on loopback; Aegis polls only an address on its own machine, so reach it through an SSH tunnel to a loopback port"
        );
    }

    let interactions = Arc::new(Interactions::new(config.max_interactions));
    match server::run(bound, config, interactions, tls).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aegis-oob: stopped: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `-V` or `--version` anywhere on the line answers with the version only,
/// before any option is checked or any port is opened.
fn asks_for_version(args: &[String]) -> bool {
    args.iter().any(|a| a == "-V" || a == "--version")
}

fn version_line() -> String {
    format!("aegis-oob {}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn version_is_answered_without_starting_the_server() {
        assert!(asks_for_version(&args(&["--version"])));
        assert!(asks_for_version(&args(&["-V"])));
        assert!(asks_for_version(&args(&[
            "--domain",
            "oob.example",
            "--version"
        ])));
        assert!(!asks_for_version(&args(&["--domain", "oob.example"])));
        assert_eq!(
            version_line(),
            format!("aegis-oob {}", env!("CARGO_PKG_VERSION"))
        );
        assert!(USAGE.contains("--version"));
    }
}
