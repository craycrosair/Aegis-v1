// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! A self-hosted out-of-band callback server for Aegis, in the spirit of
//! Burp's Collaborator. The scanner plants unique hostnames under a domain the
//! user runs this server on; when a target resolves or visits one, the lookup
//! or request lands here and is recorded. A client polls the loopback API with
//! a shared secret to pull the log back and tie each callback to the probe
//! that caused it.
//!
//! The server is passive: it answers DNS so a name resolves and replies 200 to
//! HTTP(S) so a client is not left waiting, and does nothing else with a
//! request. It keeps its log in memory only and never reaches out anywhere.

pub mod auth;
pub mod config;
pub mod dns;
pub mod http;
pub mod server;
pub mod store;
pub mod tls;

pub use config::{Config, ConfigError};
