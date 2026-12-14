// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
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
    --secret <SECRET>       Secret the polling API requires. If omitted, the
                            AEGIS_OOB_SECRET environment variable is used, and
                            if that is unset a random one is generated and
                            printed at startup.
    --dns-port <PORT>       UDP DNS port (default 53).
    --http-port <PORT>      TCP HTTP port (default 80).
    --https-port <PORT>     TCP HTTPS port (default 443).
    --poll-addr <ADDR>      Address for the loopback polling API
                            (default 127.0.0.1:8666).
    --max-interactions <N>  Callbacks kept in memory (default 10000).
    -h, --help              Show this help.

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

    let env_secret = std::env::var("AEGIS_OOB_SECRET").ok();
    let mut config = match Config::from_args(args, env_secret) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("aegis-oob: {e}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    if config.secret.is_empty() {
        let generated = uuid::Uuid::new_v4().simple().to_string();
        tracing::warn!(secret = %generated, "no secret given; generated one for the polling API");
        config.secret = generated;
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

    let interactions = Arc::new(Interactions::new(config.max_interactions));
    match server::run(bound, config, interactions, tls).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aegis-oob: stopped: {e}");
            ExitCode::FAILURE
        }
    }
}
