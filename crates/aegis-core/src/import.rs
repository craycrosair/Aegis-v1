// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Reads an API description (OpenAPI 3, Swagger 2 or a Postman 2.x
//! collection, as JSON) and turns each operation into a request the operator
//! can open in Repeater. Nothing is sent and nothing is stored here.
//!
//! Path parameters and anything the description does not give a value for
//! become `{{name}}` markers, which Repeater fills from the active
//! environment. Postman's own `{{name}}` markers are kept as they are.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use aegis_model::{EnvVariable, ErrorCode, ImportPreview, ImportedRequest, ProjectId, Scheme};
use serde_json::{Map, Value, json};

use crate::{Aegis, error};

/// Largest description read.
pub(crate) const MAX_INPUT_BYTES: usize = 20 * 1024 * 1024;
/// Most requests one description yields.
pub(crate) const MAX_REQUESTS: usize = 2000;
/// How deep an example body is built from a schema.
const MAX_SCHEMA_DEPTH: usize = 6;
/// How deep Postman folders are followed.
const MAX_FOLDER_DEPTH: usize = 16;
/// Most warnings kept, so a broken file cannot flood the screen.
const MAX_WARNINGS: usize = 50;

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Where requests go: scheme, host (a name, an address or a `{{marker}}`),
/// port and a path prefix without a trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Base {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Base {
    /// `scheme://host[:port][/path]`. A host may be a `{{marker}}`.
    pub(crate) fn parse(url: &str) -> Option<Self> {
        let url = url.trim();
        let (scheme, rest) = if let Some(r) = strip_prefix_ci(url, "https://") {
            (Scheme::Https, r)
        } else {
            (Scheme::Http, strip_prefix_ci(url, "http://")?)
        };
        let rest = rest.split(['?', '#']).next().unwrap_or("");
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return None;
        }
        let default = if scheme == Scheme::Https { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let end = v6.find(']')?;
            let after = &v6[end + 1..];
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().ok().filter(|p| *p != 0)?,
                None if after.is_empty() => default,
                None => return None,
            };
            (v6[..end].to_owned(), port)
        } else if authority.starts_with("{{") && authority.ends_with("}}") {
            (authority.to_owned(), default)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), p.parse().ok().filter(|p| *p != 0)?),
                None => (authority.to_owned(), default),
            }
        };
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        Some(Self {
            scheme,
            host,
            port,
            path: path.trim_end_matches('/').to_owned(),
        })
    }

    fn authority(&self) -> String {
        let default = if self.scheme == Scheme::Https {
            443
        } else {
            80
        };
        let host = if self.host.contains(':') && !self.host.starts_with("{{") {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// The URL scope checks are made against, when the host is known.
    pub(crate) fn url(&self, path: &str) -> Option<String> {
        (!self.host.contains("{{"))
            .then(|| format!("{}://{}{path}", self.scheme.as_str(), self.authority()))
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    // `get`, not an index: the cut can fall inside a character (T-14).
    s.get(..prefix.len())
        .filter(|start| start.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

/// One request, ready to become a Repeater tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Draft {
    pub name: String,
    pub method: String,
    pub base: Base,
    /// The request exactly as Repeater shows it, with CRLF line ends.
    pub text: String,
}

/// What a description holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Parsed {
    pub format: String,
    pub title: String,
    pub requests: Vec<Draft>,
    /// Postman collection variables, which can become an environment.
    pub variables: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

impl Parsed {
    fn warn(&mut self, message: impl Into<String>) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(message.into());
        }
    }

    fn push(&mut self, draft: Draft) -> bool {
        if self.requests.len() >= MAX_REQUESTS {
            self.warn(format!("Only the first {MAX_REQUESTS} requests were read."));
            return false;
        }
        self.requests.push(draft);
        true
    }
}

/// Reads a description. `base_url` replaces the server the description names.
pub(crate) fn parse(text: &str, base_url: Option<&str>) -> Result<Parsed, String> {
    if text.len() > MAX_INPUT_BYTES {
        return Err("the file is larger than 20 MB".to_owned());
    }
    let base = match base_url.map(str::trim).filter(|b| !b.is_empty()) {
        Some(b) => Some(Base::parse(b).ok_or_else(|| {
            "the base URL must look like https://api.example.com or http://host:8080/v1".to_owned()
        })?),
        None => None,
    };
    let text = text.trim_start_matches('\u{feff}');
    let root: Value = serde_json::from_str(text).map_err(|e| {
        let head = text.trim_start();
        if ["openapi:", "swagger:", "info:", "---"]
            .iter()
            .any(|k| head.starts_with(k))
        {
            "this looks like YAML; Aegis reads JSON, so convert it first (for example \
             yq -o=json spec.yaml > spec.json)"
                .to_owned()
        } else {
            format!("the file is not valid JSON: {e}")
        }
    })?;
    let Value::Object(obj) = &root else {
        return Err("the file is JSON but not an API description".to_owned());
    };
    if obj
        .get("openapi")
        .and_then(Value::as_str)
        .is_some_and(|v| v.starts_with("3."))
    {
        return openapi3(&root, base);
    }
    if obj.get("swagger").and_then(Value::as_str) == Some("2.0") {
        return swagger2(&root, base);
    }
    let schema = obj
        .get("info")
        .and_then(|i| i.get("schema"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if schema.contains("collection/v2") || (obj.contains_key("item") && obj.contains_key("info")) {
        return postman(&root, base);
    }
    Err(
        "this is not an OpenAPI 3, Swagger 2 or Postman 2 collection (looked for openapi, swagger or info.schema)"
            .to_owned(),
    )
}

// ---- Shared ------------------------------------------------------------------

/// A variable name Repeater accepts, made from any text.
fn variable_name(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if !out.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        out.insert(0, '_');
        out.truncate(64);
    }
    out
}

fn marker(name: &str) -> String {
    format!("{{{{{}}}}}", variable_name(name))
}

/// Percent-encodes a query or form value, leaving `{{markers}}` whole.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while !rest.is_empty() {
        if let Some(end) = rest.strip_prefix("{{").and_then(|r| r.find("}}")) {
            let len = 2 + end + 2;
            out.push_str(&rest[..len]);
            rest = &rest[len..];
            continue;
        }
        let ch = rest.chars().next().unwrap_or_default();
        let mut buf = [0u8; 4];
        for b in ch.encode_utf8(&mut buf).bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// Header values cannot hold line breaks; anything else is kept.
fn header_safe(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(TABLE[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

struct RequestParts {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    body: Option<String>,
}

fn render(base: &Base, parts: &RequestParts) -> String {
    let mut target = format!("{}{}", base.path, parts.path);
    if !target.starts_with('/') {
        target.insert(0, '/');
    }
    if !parts.query.is_empty() {
        target.push(if target.contains('?') { '&' } else { '?' });
        let q: Vec<String> = parts
            .query
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
            .collect();
        target.push_str(&q.join("&"));
    }
    let mut text = format!(
        "{} {target} HTTP/1.1\r\nHost: {}\r\n",
        parts.method,
        base.authority()
    );
    let mut seen: HashSet<String> = HashSet::from(["host".to_owned()]);
    for (name, value) in &parts.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" || lower == "host" || !seen.insert(lower) {
            continue;
        }
        let _ = write!(text, "{}: {}\r\n", header_safe(name), header_safe(value));
    }
    if !parts.cookies.is_empty() {
        let cookie: Vec<String> = parts
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let _ = write!(text, "Cookie: {}\r\n", header_safe(&cookie.join("; ")));
    }
    if let Some(body) = &parts.body {
        let _ = write!(text, "Content-Length: {}\r\n\r\n{body}", body.len());
    } else {
        text.push_str("\r\n");
    }
    text
}

// ---- Schemas -----------------------------------------------------------------

/// Follows a local `$ref` such as `#/components/schemas/Pet`.
fn resolve<'a>(root: &'a Value, value: &'a Value) -> &'a Value {
    let mut current = value;
    for _ in 0..16 {
        let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
            return current;
        };
        match reference
            .strip_prefix('#')
            .and_then(|pointer| root.pointer(&pointer.replace("~1", "/").replace("~0", "~")))
        {
            Some(next) => current = next,
            None => return &Value::Null,
        }
    }
    &Value::Null
}

/// Values built for one example body, and for all of an import's. Schemas that
/// refer to each other would otherwise multiply into gigabytes (T-13).
const MAX_SAMPLE_VALUES: usize = 2_000;
const MAX_IMPORT_VALUES: usize = 200_000;

/// Builds example values from an API description's schemas, within the limits.
struct Sampler<'a> {
    root: &'a Value,
    /// References being followed, so a schema does not contain itself.
    seen: Vec<String>,
    /// Left for this body.
    body: usize,
    /// Left for the import.
    import: usize,
    /// Something was left out because a limit was reached.
    cut: bool,
}

/// What a copied value counts for: its parts, and its text.
fn weight(value: &Value) -> usize {
    match value {
        Value::String(s) => 1 + s.len() / 64,
        Value::Array(a) => a.iter().map(weight).fold(1, usize::saturating_add),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| k.len() / 64 + weight(v))
            .fold(1, usize::saturating_add),
        _ => 1,
    }
}

impl<'a> Sampler<'a> {
    fn new(root: &'a Value) -> Self {
        Self {
            root,
            seen: Vec::new(),
            body: 0,
            import: MAX_IMPORT_VALUES,
            cut: false,
        }
    }

    /// The example value for one body.
    fn example(&mut self, schema: &Value) -> Value {
        self.body = MAX_SAMPLE_VALUES.min(self.import);
        self.seen.clear();
        let given = self.body;
        let value = self.sample(schema, 0);
        self.import -= given - self.body;
        value
    }

    /// Whether another value may be built.
    fn spent(&mut self) -> bool {
        self.cut |= self.body == 0;
        self.body == 0
    }

    fn copy(&mut self, value: &Value) -> Value {
        self.body = self.body.saturating_sub(weight(value));
        value.clone()
    }

    /// An example value for a schema: its own example, default or first enum
    /// value, or one built from its type.
    fn sample(&mut self, schema: &Value, depth: usize) -> Value {
        if self.spent() {
            return Value::Null;
        }
        // Counted even when it stays empty: its name is written too.
        self.body -= 1;
        if depth > MAX_SCHEMA_DEPTH {
            return Value::Null;
        }
        let reference = schema
            .get("$ref")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(r) = &reference {
            if self.seen.contains(r) {
                return Value::Null;
            }
            self.seen.push(r.clone());
        }
        let s = resolve(self.root, schema);
        let value = self.sample_resolved(s, depth);
        if reference.is_some() {
            self.seen.pop();
        }
        value
    }

    fn sample_resolved(&mut self, s: &Value, depth: usize) -> Value {
        for key in ["example", "default", "const"] {
            if let Some(v) = s.get(key) {
                return self.copy(v);
            }
        }
        if let Some(v) = s
            .get("examples")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            return self.copy(v);
        }
        if let Some(v) = s
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            return self.copy(v);
        }
        if let Some(all) = s.get("allOf").and_then(Value::as_array) {
            let mut merged = Map::new();
            for part in all {
                if let Value::Object(o) = self.sample(part, depth + 1) {
                    merged.extend(o);
                }
            }
            return Value::Object(merged);
        }
        for key in ["oneOf", "anyOf"] {
            if let Some(first) = s.get(key).and_then(Value::as_array).and_then(|a| a.first()) {
                return self.sample(first, depth + 1);
            }
        }
        let kind = match s.get("type") {
            Some(Value::String(t)) => t.as_str(),
            Some(Value::Array(types)) => types
                .iter()
                .filter_map(Value::as_str)
                .find(|t| *t != "null")
                .unwrap_or("null"),
            _ if s.get("properties").is_some() => "object",
            _ if s.get("items").is_some() => "array",
            _ => "",
        };
        match kind {
            "object" => {
                let mut out = Map::new();
                if let Some(props) = s.get("properties").and_then(Value::as_object) {
                    for (name, prop) in props {
                        if self.spent() {
                            break;
                        }
                        if resolve(self.root, prop).get("readOnly") == Some(&Value::Bool(true)) {
                            continue;
                        }
                        out.insert(name.clone(), self.sample(prop, depth + 1));
                    }
                }
                Value::Object(out)
            }
            "array" => match s.get("items") {
                Some(items) => {
                    let item = self.sample(items, depth + 1);
                    Value::Array(if item.is_null() {
                        Vec::new()
                    } else {
                        vec![item]
                    })
                }
                None => json!([]),
            },
            "integer" | "number" => json!(0),
            "boolean" => json!(false),
            "string" => json!(match s.get("format").and_then(Value::as_str) {
                Some("date-time") => "2026-01-01T00:00:00Z",
                Some("date") => "2026-01-01",
                Some("email") => "user@example.com",
                Some("uuid") => "00000000-0000-0000-0000-000000000000",
                Some("uri" | "url") => "https://example.com/",
                Some("ipv4") => "192.0.2.1",
                Some("byte") => "",
                _ => "string",
            }),
            _ => Value::Null,
        }
    }
}

fn flat_form(value: &Value) -> Vec<(String, String)> {
    match value {
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| (k.clone(), scalar(v).unwrap_or_default()))
            .collect(),
        _ => Vec::new(),
    }
}

// ---- OpenAPI 3 -----------------------------------------------------------------

fn title_of(root: &Value, fallback: &str) -> String {
    root.get("info")
        .and_then(|i| i.get("title").or_else(|| i.get("name")))
        .and_then(Value::as_str)
        .unwrap_or(fallback)
        .chars()
        .take(200)
        .collect()
}

/// Parameters of an operation: those of its path, replaced by its own of the
/// same name and place.
fn parameters<'a>(root: &'a Value, item: &'a Value, op: &'a Value) -> Vec<&'a Value> {
    let mut out: Vec<&Value> = Vec::new();
    for list in [item.get("parameters"), op.get("parameters")] {
        for p in list.and_then(Value::as_array).into_iter().flatten() {
            let p = resolve(root, p);
            let key = (p.get("name"), p.get("in"));
            out.retain(|q| (q.get("name"), q.get("in")) != key);
            out.push(p);
        }
    }
    out
}

fn parameter_value(root: &Value, p: &Value, name: &str) -> Option<String> {
    if let Some(v) = p.get("example") {
        return scalar(v);
    }
    if let Some(v) = p
        .get("examples")
        .and_then(Value::as_object)
        .and_then(|e| e.values().next())
        .map(|e| resolve(root, e))
        .and_then(|e| e.get("value"))
    {
        return scalar(v);
    }
    let schema = p.get("schema").map_or(p, |s| resolve(root, s));
    for key in ["example", "default"] {
        if let Some(v) = schema.get(key) {
            return scalar(v);
        }
    }
    if let Some(v) = schema
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        return scalar(v);
    }
    let _ = name;
    None
}

/// Adds query, header and cookie parameters; returns the path with path
/// parameters as markers.
fn apply_parameters(
    root: &Value,
    params: &[&Value],
    path: &str,
    parts: &mut RequestParts,
) -> String {
    let mut path = path.to_owned();
    for p in params {
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let place = p.get("in").and_then(Value::as_str).unwrap_or("");
        let required = p.get("required") == Some(&Value::Bool(true)) || place == "path";
        let given = parameter_value(root, p, name);
        if place == "path" {
            let value = given.map_or_else(|| marker(name), |v| encode(&v));
            path = path.replace(&format!("{{{name}}}"), &value);
            continue;
        }
        if !required && given.is_none() {
            continue;
        }
        let value = given.unwrap_or_else(|| marker(name));
        match place {
            "query" => parts.query.push((name.to_owned(), value)),
            "header" => {
                let lower = name.to_ascii_lowercase();
                if !matches!(lower.as_str(), "accept" | "content-type" | "authorization") {
                    parts.headers.push((name.to_owned(), value));
                }
            }
            "cookie" => parts.cookies.push((name.to_owned(), value)),
            _ => {}
        }
    }
    path
}

/// Adds the credentials the first security requirement names, as markers.
fn apply_security(
    requirement: Option<&Value>,
    schemes: Option<&Value>,
    root: &Value,
    parts: &mut RequestParts,
) {
    let Some(first) = requirement
        .and_then(Value::as_array)
        .and_then(|reqs| {
            reqs.iter()
                .find(|r| r.as_object().is_some_and(|o| !o.is_empty()))
        })
        .and_then(Value::as_object)
    else {
        return;
    };
    for name in first.keys() {
        let Some(scheme) = schemes.and_then(|s| s.get(name)).map(|s| resolve(root, s)) else {
            continue;
        };
        let kind = scheme.get("type").and_then(Value::as_str).unwrap_or("");
        let var = marker(name);
        match kind {
            "http" => {
                let how = scheme
                    .get("scheme")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let value = if how == "basic" {
                    format!("Basic {var}")
                } else {
                    format!("Bearer {var}")
                };
                parts.headers.push(("Authorization".to_owned(), value));
            }
            "basic" => parts
                .headers
                .push(("Authorization".to_owned(), format!("Basic {var}"))),
            "apiKey" => {
                let key = scheme
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(name)
                    .to_owned();
                match scheme.get("in").and_then(Value::as_str) {
                    Some("query") => parts.query.push((key, var)),
                    Some("cookie") => parts.cookies.push((key, var)),
                    _ => parts.headers.push((key, var)),
                }
            }
            "oauth2" | "openIdConnect" => parts
                .headers
                .push(("Authorization".to_owned(), format!("Bearer {var}"))),
            _ => {}
        }
    }
}

const BODY_TYPES: [&str; 5] = [
    "application/json",
    "application/x-www-form-urlencoded",
    "text/plain",
    "application/xml",
    "multipart/form-data",
];

fn pick_media(content: &Map<String, Value>) -> Option<(&str, &Value)> {
    for wanted in BODY_TYPES {
        if let Some((k, v)) = content.iter().find(|(k, _)| {
            k.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(wanted)
        }) {
            return Some((k.as_str(), v));
        }
    }
    content
        .iter()
        .find(|(k, _)| k.contains("json"))
        .or_else(|| content.iter().next())
        .map(|(k, v)| (k.as_str(), v))
}

/// A form body, its fields in the order given.
fn form_body(base: &str, media_type: &str, pairs: &[(String, String)]) -> (String, String) {
    if base == "multipart/form-data" {
        let boundary = "AegisFormBoundary7MA4YWxkTrZu0gW";
        let mut body = String::new();
        for (k, v) in pairs {
            let _ = write!(
                body,
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{v}\r\n",
                k.replace('"', "%22").replace(['\r', '\n'], " ")
            );
        }
        let _ = write!(body, "--{boundary}--\r\n");
        return (format!("multipart/form-data; boundary={boundary}"), body);
    }
    let encoded: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect();
    (media_type.to_owned(), encoded.join("&"))
}

fn body_text(
    media_type: &str,
    example: &Value,
    parsed: &mut Parsed,
    name: &str,
) -> Option<(String, String)> {
    let base = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if base == "application/x-www-form-urlencoded" || base == "multipart/form-data" {
        if base == "multipart/form-data" {
            parsed.warn(format!(
                "{name}: multipart parts are written as text; a file part holds sample text."
            ));
        }
        return Some(form_body(&base, media_type, &flat_form(example)));
    }
    let text = match example {
        Value::String(s) if !base.contains("json") => s.clone(),
        Value::Null => return None,
        other => serde_json::to_string_pretty(other).unwrap_or_default(),
    };
    Some((media_type.to_owned(), text))
}

fn openapi3(root: &Value, base: Option<Base>) -> Result<Parsed, String> {
    let mut parsed = Parsed {
        format: format!(
            "OpenAPI {}",
            root.get("openapi").and_then(Value::as_str).unwrap_or("3")
        ),
        title: title_of(root, "OpenAPI"),
        ..Parsed::default()
    };
    let base = match base {
        Some(b) => b,
        None => server_base(root.get("servers")).ok_or_else(|| {
            "the description names no absolute server URL; enter a base URL".to_owned()
        })?,
    };
    let schemes = root
        .get("components")
        .and_then(|c| c.get("securitySchemes"));
    let paths = root
        .get("paths")
        .and_then(Value::as_object)
        .ok_or("the description has no paths")?;
    let mut sampler = Sampler::new(root);
    'paths: for (path, item) in paths {
        let item = resolve(root, item);
        let item_servers = item.get("servers").and_then(|s| server_base(Some(s)));
        for method in METHODS {
            let Some(op) = item.get(method) else { continue };
            let op_base = op
                .get("servers")
                .and_then(|s| server_base(Some(s)))
                .or_else(|| item_servers.clone())
                .unwrap_or_else(|| base.clone());
            let name = op
                .get("summary")
                .or_else(|| op.get("operationId"))
                .and_then(Value::as_str)
                .map_or_else(
                    || format!("{} {path}", method.to_uppercase()),
                    str::to_owned,
                );
            let mut parts = RequestParts {
                method: method.to_ascii_uppercase(),
                path: String::new(),
                query: Vec::new(),
                headers: Vec::new(),
                cookies: Vec::new(),
                body: None,
            };
            let params = parameters(root, item, op);
            parts.path = apply_parameters(root, &params, path, &mut parts);
            apply_security(
                op.get("security").or_else(|| root.get("security")),
                schemes,
                root,
                &mut parts,
            );
            let wants_json = op
                .get("responses")
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|r| r.values())
                .filter_map(|r| resolve(root, r).get("content").and_then(Value::as_object))
                .any(|c| c.keys().any(|k| k.contains("json")));
            parts.headers.push((
                "Accept".to_owned(),
                if wants_json {
                    "application/json"
                } else {
                    "*/*"
                }
                .to_owned(),
            ));
            if let Some(content) = op
                .get("requestBody")
                .map(|b| resolve(root, b))
                .and_then(|b| b.get("content"))
                .and_then(Value::as_object)
                && let Some((media_type, media)) = pick_media(content)
            {
                let example = media
                    .get("example")
                    .cloned()
                    .or_else(|| {
                        media
                            .get("examples")
                            .and_then(Value::as_object)
                            .and_then(|e| e.values().next())
                            .map(|e| resolve(root, e))
                            .and_then(|e| e.get("value"))
                            .cloned()
                    })
                    .unwrap_or_else(|| {
                        media
                            .get("schema")
                            .map_or(Value::Null, |s| sampler.example(s))
                    });
                if let Some((content_type, body)) =
                    body_text(media_type, &example, &mut parsed, &name)
                {
                    parts
                        .headers
                        .push(("Content-Type".to_owned(), content_type));
                    parts.body = Some(body);
                }
            }
            let draft = Draft {
                name,
                method: parts.method.clone(),
                text: render(&op_base, &parts),
                base: op_base,
            };
            if !parsed.push(draft) {
                break 'paths;
            }
        }
    }
    if sampler.cut {
        parsed.warn(
            "Some example bodies were cut short, because their schemas describe too many values.",
        );
    }
    Ok(parsed)
}

/// The first server's URL with its variables set to their defaults.
fn server_base(servers: Option<&Value>) -> Option<Base> {
    let server = servers?.as_array()?.first()?;
    let mut url = server.get("url")?.as_str()?.to_owned();
    if let Some(vars) = server.get("variables").and_then(Value::as_object) {
        for (name, var) in vars {
            if let Some(default) = var.get("default").and_then(scalar) {
                url = url.replace(&format!("{{{name}}}"), &default);
            }
        }
    }
    Base::parse(&url)
}

// ---- Swagger 2 -----------------------------------------------------------------

fn swagger2(root: &Value, base: Option<Base>) -> Result<Parsed, String> {
    let mut parsed = Parsed {
        format: "Swagger 2.0".to_owned(),
        title: title_of(root, "Swagger"),
        ..Parsed::default()
    };
    let base = match base {
        Some(b) => b,
        None => {
            let host = root
                .get("host")
                .and_then(Value::as_str)
                .ok_or_else(|| "the description names no host; enter a base URL".to_owned())?;
            let scheme = root
                .get("schemes")
                .and_then(Value::as_array)
                .and_then(|s| {
                    s.iter()
                        .filter_map(Value::as_str)
                        .find(|s| *s == "https")
                        .or_else(|| s.iter().filter_map(Value::as_str).next())
                })
                .unwrap_or("https");
            let base_path = root.get("basePath").and_then(Value::as_str).unwrap_or("");
            Base::parse(&format!("{scheme}://{host}{base_path}")).ok_or_else(|| {
                "the description's host is not usable; enter a base URL".to_owned()
            })?
        }
    };
    let schemes = root.get("securityDefinitions");
    let root_consumes = root.get("consumes").and_then(Value::as_array);
    let paths = root
        .get("paths")
        .and_then(Value::as_object)
        .ok_or("the description has no paths")?;
    let mut sampler = Sampler::new(root);
    'paths: for (path, item) in paths {
        let item = resolve(root, item);
        for method in METHODS {
            let Some(op) = item.get(method) else { continue };
            let name = op
                .get("summary")
                .or_else(|| op.get("operationId"))
                .and_then(Value::as_str)
                .map_or_else(
                    || format!("{} {path}", method.to_uppercase()),
                    str::to_owned,
                );
            let mut parts = RequestParts {
                method: method.to_ascii_uppercase(),
                path: String::new(),
                query: Vec::new(),
                headers: Vec::new(),
                cookies: Vec::new(),
                body: None,
            };
            let params = parameters(root, item, op);
            parts.path = apply_parameters(root, &params, path, &mut parts);
            apply_security(
                op.get("security").or_else(|| root.get("security")),
                schemes,
                root,
                &mut parts,
            );
            let produces_json = op
                .get("produces")
                .or_else(|| root.get("produces"))
                .and_then(Value::as_array)
                .is_some_and(|p| {
                    p.iter()
                        .filter_map(Value::as_str)
                        .any(|t| t.contains("json"))
                });
            parts.headers.push((
                "Accept".to_owned(),
                if produces_json {
                    "application/json"
                } else {
                    "*/*"
                }
                .to_owned(),
            ));
            let consumes: Vec<&str> = op
                .get("consumes")
                .and_then(Value::as_array)
                .or(root_consumes)
                .map(|c| c.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if let Some(body) = params
                .iter()
                .find(|p| p.get("in").and_then(Value::as_str) == Some("body"))
            {
                let example = body
                    .get("schema")
                    .map_or(Value::Null, |s| sampler.example(s));
                let media = consumes
                    .iter()
                    .find(|c| c.contains("json"))
                    .or_else(|| consumes.first())
                    .copied()
                    .unwrap_or("application/json");
                if let Some((content_type, text)) = body_text(media, &example, &mut parsed, &name) {
                    parts
                        .headers
                        .push(("Content-Type".to_owned(), content_type));
                    parts.body = Some(text);
                }
            } else {
                let form: Vec<(String, String)> = params
                    .iter()
                    .filter(|p| p.get("in").and_then(Value::as_str) == Some("formData"))
                    .filter_map(|p| {
                        let name = p.get("name").and_then(Value::as_str)?;
                        let value = parameter_value(root, p, name).unwrap_or_else(|| marker(name));
                        Some((name.to_owned(), value))
                    })
                    .collect();
                if !form.is_empty() {
                    let media = if consumes.iter().any(|c| c.starts_with("multipart/")) {
                        "multipart/form-data"
                    } else {
                        "application/x-www-form-urlencoded"
                    };
                    let (content_type, text) = form_body(media, media, &form);
                    parts
                        .headers
                        .push(("Content-Type".to_owned(), content_type));
                    parts.body = Some(text);
                }
            }
            let draft = Draft {
                name,
                method: parts.method.clone(),
                text: render(&base, &parts),
                base: base.clone(),
            };
            if !parsed.push(draft) {
                break 'paths;
            }
        }
    }
    if sampler.cut {
        parsed.warn(
            "Some example bodies were cut short, because their schemas describe too many values.",
        );
    }
    Ok(parsed)
}

// ---- Postman 2.x -----------------------------------------------------------------

/// The secret-looking names whose values start masked.
pub(crate) fn looks_secret(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "token", "secret", "password", "passwd", "apikey", "api_key", "api-key", "auth", "cookie",
        "session", "key",
    ]
    .iter()
    .any(|w| lower.contains(w))
}

fn postman(root: &Value, base: Option<Base>) -> Result<Parsed, String> {
    let mut parsed = Parsed {
        format: "Postman collection".to_owned(),
        title: title_of(root, "Postman collection"),
        ..Parsed::default()
    };
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for v in root
        .get("variable")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if v.get("disabled") == Some(&Value::Bool(true)) {
            continue;
        }
        let Some(key) = v.get("key").or_else(|| v.get("id")).and_then(Value::as_str) else {
            continue;
        };
        let value = v.get("value").and_then(scalar).unwrap_or_default();
        let name = variable_name(key);
        if let std::collections::btree_map::Entry::Vacant(slot) = vars.entry(name.clone()) {
            parsed.variables.push((name, value.clone()));
            slot.insert(value);
        }
    }
    let items = root
        .get("item")
        .and_then(Value::as_array)
        .ok_or("the collection has no items")?;
    let ctx = PostmanContext { base, vars };
    walk(&ctx, items, "", root.get("auth"), 0, &mut parsed);
    Ok(parsed)
}

struct PostmanContext {
    base: Option<Base>,
    vars: BTreeMap<String, String>,
}

fn walk(
    ctx: &PostmanContext,
    items: &[Value],
    folder: &str,
    auth: Option<&Value>,
    depth: usize,
    parsed: &mut Parsed,
) -> bool {
    if depth > MAX_FOLDER_DEPTH {
        parsed.warn("Folders nested more than 16 deep were not read.");
        return true;
    }
    for item in items {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Untitled");
        let full = if folder.is_empty() {
            name.to_owned()
        } else {
            format!("{folder} / {name}")
        };
        let item_auth = item.get("auth").or(auth);
        if let Some(children) = item.get("item").and_then(Value::as_array) {
            if !walk(ctx, children, &full, item_auth, depth + 1, parsed) {
                return false;
            }
            continue;
        }
        let Some(request) = item.get("request") else {
            continue;
        };
        match postman_request(ctx, request, item_auth, &full, parsed) {
            Some(draft) => {
                if !parsed.push(draft) {
                    return false;
                }
            }
            None => parsed.warn(format!("{full}: skipped, its URL could not be read.")),
        }
    }
    true
}

/// A Postman URL: `{{baseUrl}}/path` uses the base URL entered, else the
/// collection variable's value when that is an absolute URL.
fn postman_url(ctx: &PostmanContext, raw: &str) -> Option<(Base, String)> {
    let raw = raw.trim();
    let mut absolute = raw.to_owned();
    if let Some(rest) = raw.strip_prefix("{{") {
        let end = rest.find("}}")?;
        let name = &rest[..end];
        let tail = &rest[end + 2..];
        let replacement = ctx
            .base
            .as_ref()
            .map(|b| format!("{}://{}{}", b.scheme.as_str(), b.authority(), b.path))
            .or_else(|| {
                ctx.vars
                    .get(&variable_name(name))
                    .filter(|v| Base::parse(v).is_some())
                    .cloned()
            });
        absolute = match replacement {
            Some(r) => format!("{}{tail}", r.trim_end_matches('/')),
            // Keep the marker as the host, so an environment can supply it.
            None => format!("https://{{{{{name}}}}}{tail}"),
        };
    } else if !absolute.contains("://") {
        absolute = format!("http://{absolute}");
    }
    let base = Base::parse(&absolute)?;
    let after_scheme = &absolute[absolute.find("://")? + 3..];
    let target = after_scheme.find('/').map_or("/", |i| &after_scheme[i..]);
    let target = target.split('#').next().unwrap_or("/");
    let base = Base {
        path: String::new(),
        ..base
    };
    Some((base, target.to_owned()))
}

fn postman_request(
    ctx: &PostmanContext,
    request: &Value,
    auth: Option<&Value>,
    name: &str,
    parsed: &mut Parsed,
) -> Option<Draft> {
    let (method, url, headers, body, auth) = match request {
        Value::String(url) => (
            "GET".to_owned(),
            Value::String(url.clone()),
            None,
            None,
            auth,
        ),
        Value::Object(r) => (
            r.get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase(),
            r.get("url").cloned().unwrap_or(Value::Null),
            r.get("header").and_then(Value::as_array),
            r.get("body"),
            r.get("auth").or(auth),
        ),
        _ => return None,
    };
    let raw = match &url {
        Value::String(s) => s.clone(),
        Value::Object(u) => u
            .get("raw")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| postman_url_from_parts(u))?,
        _ => return None,
    };
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let (base, mut target) = postman_url(ctx, &raw)?;
    let mut parts = RequestParts {
        method: method.clone(),
        path: String::new(),
        query: Vec::new(),
        headers: Vec::new(),
        cookies: Vec::new(),
        body: None,
    };
    for h in headers.into_iter().flatten() {
        if h.get("disabled") == Some(&Value::Bool(true)) {
            continue;
        }
        if let (Some(k), Some(v)) = (
            h.get("key").and_then(Value::as_str),
            h.get("value").and_then(scalar),
        ) {
            parts.headers.push((k.to_owned(), v));
        }
    }
    postman_auth(auth, &mut parts, &mut target, name, parsed);
    if let Some(body) = body {
        let has_type = parts
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        match body.get("mode").and_then(Value::as_str) {
            Some("raw") => {
                let text = body
                    .get("raw")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if !has_type {
                    let language = body
                        .get("options")
                        .and_then(|o| o.get("raw"))
                        .and_then(|r| r.get("language"))
                        .and_then(Value::as_str)
                        .unwrap_or("text");
                    let content_type = match language {
                        "json" => "application/json",
                        "xml" => "application/xml",
                        "html" => "text/html",
                        "javascript" => "application/javascript",
                        _ => "text/plain",
                    };
                    parts
                        .headers
                        .push(("Content-Type".to_owned(), content_type.to_owned()));
                }
                if !text.is_empty() {
                    parts.body = Some(text);
                }
            }
            Some("urlencoded") => {
                let pairs: Vec<String> = body
                    .get("urlencoded")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|p| p.get("disabled") != Some(&Value::Bool(true)))
                    .filter_map(|p| {
                        Some(format!(
                            "{}={}",
                            encode(p.get("key")?.as_str()?),
                            encode(&p.get("value").and_then(scalar).unwrap_or_default())
                        ))
                    })
                    .collect();
                if !has_type {
                    parts.headers.push((
                        "Content-Type".to_owned(),
                        "application/x-www-form-urlencoded".to_owned(),
                    ));
                }
                parts.body = Some(pairs.join("&"));
            }
            Some("formdata") => {
                let mut form: Vec<(String, String)> = Vec::new();
                for p in body
                    .get("formdata")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if p.get("disabled") == Some(&Value::Bool(true)) {
                        continue;
                    }
                    let Some(key) = p.get("key").and_then(Value::as_str) else {
                        continue;
                    };
                    if p.get("type").and_then(Value::as_str) == Some("file") {
                        parsed.warn(format!("{name}: the file field \"{key}\" was left out."));
                        continue;
                    }
                    form.push((
                        key.to_owned(),
                        p.get("value").and_then(scalar).unwrap_or_default(),
                    ));
                }
                parts
                    .headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
                let (content_type, text) =
                    form_body("multipart/form-data", "multipart/form-data", &form);
                parts
                    .headers
                    .push(("Content-Type".to_owned(), content_type));
                parts.body = Some(text);
            }
            Some("graphql") => {
                let g = body.get("graphql").cloned().unwrap_or(Value::Null);
                let variables = g
                    .get("variables")
                    .and_then(Value::as_str)
                    .and_then(|v| serde_json::from_str::<Value>(v).ok())
                    .unwrap_or_else(|| json!({}));
                let payload = json!({
                    "query": g.get("query").and_then(Value::as_str).unwrap_or(""),
                    "variables": variables,
                });
                if !has_type {
                    parts
                        .headers
                        .push(("Content-Type".to_owned(), "application/json".to_owned()));
                }
                parts.body = Some(serde_json::to_string_pretty(&payload).unwrap_or_default());
            }
            Some("file") => parsed.warn(format!("{name}: the file body was left out.")),
            _ => {}
        }
    }
    parts.path = target;
    Some(Draft {
        name: name.chars().take(200).collect(),
        method,
        text: render(&base, &parts),
        base,
    })
}

fn postman_url_from_parts(u: &Map<String, Value>) -> Option<String> {
    let protocol = u.get("protocol").and_then(Value::as_str).unwrap_or("https");
    let host = match u.get("host")? {
        Value::Array(h) => h
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("."),
        Value::String(h) => h.clone(),
        _ => return None,
    };
    let port = u
        .get("port")
        .and_then(Value::as_str)
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    let path = match u.get("path") {
        Some(Value::Array(p)) => p
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("/"),
        Some(Value::String(p)) => p.trim_start_matches('/').to_owned(),
        _ => String::new(),
    };
    let query: Vec<String> = u
        .get("query")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|q| q.get("disabled") != Some(&Value::Bool(true)))
        .filter_map(|q| {
            let k = q.get("key")?.as_str()?;
            Some(format!(
                "{k}={}",
                q.get("value").and_then(scalar).unwrap_or_default()
            ))
        })
        .collect();
    let mut url = if host.starts_with("{{") {
        format!("{host}{port}/{path}")
    } else {
        format!("{protocol}://{host}{port}/{path}")
    };
    if !query.is_empty() {
        url.push('?');
        url.push_str(&query.join("&"));
    }
    Some(url)
}

fn auth_value<'a>(auth: &'a Value, kind: &str, key: &str) -> Option<&'a Value> {
    match auth.get(kind)? {
        Value::Array(list) => list
            .iter()
            .find(|e| e.get("key").and_then(Value::as_str) == Some(key))
            .and_then(|e| e.get("value")),
        Value::Object(map) => map.get(key),
        _ => None,
    }
}

fn postman_auth(
    auth: Option<&Value>,
    parts: &mut RequestParts,
    target: &mut String,
    name: &str,
    parsed: &mut Parsed,
) {
    let Some(auth) = auth else { return };
    let has_auth = parts
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
    match auth.get("type").and_then(Value::as_str) {
        Some("bearer") if !has_auth => {
            let token = auth_value(auth, "bearer", "token")
                .and_then(scalar)
                .unwrap_or_else(|| marker("token"));
            parts
                .headers
                .push(("Authorization".to_owned(), format!("Bearer {token}")));
        }
        Some("basic") if !has_auth => {
            let user = auth_value(auth, "basic", "username")
                .and_then(scalar)
                .unwrap_or_default();
            let pass = auth_value(auth, "basic", "password")
                .and_then(scalar)
                .unwrap_or_default();
            let value = if user.contains("{{") || pass.contains("{{") {
                parsed.warn(format!(
                    "{name}: basic credentials use variables, so the header uses {{{{basic_auth}}}}; set it to base64 of user:password."
                ));
                marker("basic_auth")
            } else {
                base64(format!("{user}:{pass}").as_bytes())
            };
            parts
                .headers
                .push(("Authorization".to_owned(), format!("Basic {value}")));
        }
        Some("apikey") => {
            let key = auth_value(auth, "apikey", "key")
                .and_then(scalar)
                .unwrap_or_else(|| "X-API-Key".to_owned());
            let value = auth_value(auth, "apikey", "value")
                .and_then(scalar)
                .unwrap_or_else(|| marker("apiKey"));
            if auth_value(auth, "apikey", "in").and_then(Value::as_str) == Some("query") {
                target.push(if target.contains('?') { '&' } else { '?' });
                let _ = write!(target, "{}={}", encode(&key), encode(&value));
            } else {
                parts.headers.push((key, value));
            }
        }
        Some("noauth") | None => {}
        Some(other) => parsed.warn(format!(
            "{name}: {other} authentication is not converted; add it in Repeater."
        )),
    }
}

impl Aegis {
    /// Reads an API description and says, for each request, whether the
    /// project scope allows its host. Nothing is sent or saved.
    pub fn import_parse(
        &self,
        id: &ProjectId,
        text: &str,
        base_url: Option<&str>,
    ) -> crate::Result<ImportPreview> {
        // The project must be open; its scope decides what is marked.
        self.db(id)?;
        let parsed = parse(text, base_url).map_err(|m| error(ErrorCode::InvalidInput, m))?;
        let mut allowed = self.scope_checker(id)?;
        let mut requests = Vec::with_capacity(parsed.requests.len());
        for draft in parsed.requests {
            // Decided on the path too, a variable in it standing for its name.
            let path = crate::request_path(&draft.text)
                .replace("{{", "")
                .replace("}}", "");
            let in_scope = draft.base.url(&path).map(&mut allowed);
            requests.push(ImportedRequest {
                name: draft.name,
                method: draft.method,
                scheme: draft.base.scheme,
                host: draft.base.host,
                port: draft.base.port,
                request: draft.text,
                in_scope,
            });
        }
        let mut warnings = parsed.warnings;
        let mut variables = Vec::new();
        for (name, value) in parsed.variables {
            if variables.len() >= aegis_store::MAX_VARIABLES {
                warnings.push(format!(
                    "Only the first {} variables were kept.",
                    aegis_store::MAX_VARIABLES
                ));
                break;
            }
            if value.len() > aegis_store::MAX_VALUE_BYTES {
                warnings.push(format!("The variable {name} is too long to keep."));
                continue;
            }
            variables.push(EnvVariable {
                secret: looks_secret(&name),
                name,
                value,
            });
        }
        Ok(ImportPreview {
            format: parsed.format,
            title: parsed.title,
            requests,
            variables,
            warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_urls_are_read_strictly() {
        let b = Base::parse("https://API.test:8443/v1/").unwrap();
        assert_eq!(
            (b.scheme, b.host.as_str(), b.port, b.path.as_str()),
            (Scheme::Https, "API.test", 8443, "/v1")
        );
        assert_eq!(Base::parse("http://[::1]/x").unwrap().authority(), "[::1]");
        assert_eq!(Base::parse("https://{{host}}/a").unwrap().host, "{{host}}");
        for bad in [
            "ftp://a",
            "/relative",
            "https://",
            "https://u:p@a.test",
            "https://a.test:0",
            "https://a b",
        ] {
            assert!(Base::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_base_url_outside_ascii_is_refused_or_read_but_never_crashes() {
        for text in ["http://éxample.test", "httpé://x", "é", "https:/é/x"] {
            let _ = Base::parse(text);
            let spec = json!({"openapi": "3.0.0", "servers": [{"url": text}], "paths": {}});
            let _ = parse(&spec.to_string(), None);
        }
    }

    #[test]
    fn encoding_keeps_markers_whole() {
        assert_eq!(encode("a b&{{tok}}/é"), "a%20b%26{{tok}}%2F%C3%A9");
        assert_eq!(encode("{{open"), "%7B%7Bopen");
        assert_eq!(variable_name("api key"), "api_key");
        assert_eq!(variable_name("1st"), "_1st");
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"ab"), "YWI=");
    }

    #[test]
    fn schemas_become_examples_without_looping() {
        let root = json!({"components": {"schemas": {
            "Node": {"type": "object", "properties": {
                "id": {"type": "integer", "readOnly": true},
                "name": {"type": "string"},
                "when": {"type": "string", "format": "date-time"},
                "next": {"$ref": "#/components/schemas/Node"},
                "tags": {"type": "array", "items": {"type": "string", "enum": ["a", "b"]}}
            }}
        }}});
        let v = Sampler::new(&root).example(&json!({"$ref": "#/components/schemas/Node"}));
        assert_eq!(
            v,
            json!({"name": "string", "when": "2026-01-01T00:00:00Z", "next": null, "tags": ["a"]})
        );
    }

    /// T-13: schemas that all refer to each other would build a body that
    /// grows with every one added; what is built stays within its limit.
    #[test]
    fn schemas_that_refer_to_each_other_stay_small() {
        let n = 14;
        let mut schemas = Map::new();
        for i in 0..n {
            let props: Map<String, Value> = (0..n)
                .filter(|j| *j != i)
                .map(|j| {
                    let to = json!({"$ref": format!("#/components/schemas/S{j}")});
                    (format!("p{j}"), to)
                })
                .collect();
            schemas.insert(
                format!("S{i}"),
                json!({"type": "object", "properties": props}),
            );
        }
        let post = json!({"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/S0"}}}}}});
        let paths: Map<String, Value> =
            (0..300).map(|i| (format!("/x{i}"), post.clone())).collect();
        let spec = json!({"openapi": "3.0.0", "info": {"title": "t"},
            "servers": [{"url": "https://a.test"}],
            "components": {"schemas": schemas}, "paths": paths});
        let p = parse(&spec.to_string(), None).unwrap();
        assert_eq!(p.requests.len(), 300);
        let total: usize = p.requests.iter().map(|r| r.text.len()).sum();
        assert!(total < 8 * 1024 * 1024, "{total}");
        assert!(p.requests[0].text.len() > 1_000, "the first body is built");
        assert!(p.warnings.iter().any(|w| w.contains("cut short")));
    }

    #[test]
    fn junk_is_explained() {
        assert!(
            parse("not json", None)
                .unwrap_err()
                .contains("not valid JSON")
        );
        assert!(
            parse("[1]", None)
                .unwrap_err()
                .contains("not an API description")
        );
        assert!(
            parse("{\"a\":1}", None)
                .unwrap_err()
                .contains("not an OpenAPI 3")
        );
        assert!(
            parse("{\"openapi\":\"3.0.0\",\"paths\":{}}", Some("nope"))
                .unwrap_err()
                .contains("base URL")
        );
        assert!(
            parse("{\"openapi\":\"3.0.0\",\"paths\":{}}", None)
                .unwrap_err()
                .contains("no absolute server")
        );
    }

    const PETSTORE: &str = r##"{
      "openapi": "3.0.3",
      "info": {"title": "Pets", "version": "1"},
      "servers": [{"url": "https://{env}.pets.test/v1", "variables": {"env": {"default": "api"}}}],
      "security": [{"bearer": []}],
      "components": {
        "securitySchemes": {
          "bearer": {"type": "http", "scheme": "bearer"},
          "key": {"type": "apiKey", "in": "query", "name": "api_key"}
        },
        "parameters": {"Limit": {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 20}}},
        "schemas": {"Pet": {"type": "object", "required": ["name"], "properties": {
          "id": {"type": "integer", "readOnly": true},
          "name": {"type": "string", "example": "Rex"},
          "kind": {"type": "string", "enum": ["dog", "cat"]}
        }}}
      },
      "paths": {
        "/pets": {
          "get": {"operationId": "listPets",
                  "parameters": [{"$ref": "#/components/parameters/Limit"},
                                 {"name": "q", "in": "query"},
                                 {"name": "X-Trace", "in": "header", "required": true}],
                  "responses": {"200": {"description": "ok", "content": {"application/json": {}}}}},
          "post": {"summary": "Add a pet",
                   "security": [{"key": []}],
                   "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}},
                   "responses": {"201": {"description": "made"}}}
        },
        "/pets/{petId}": {
          "parameters": [{"name": "petId", "in": "path", "required": true, "schema": {"type": "string"}}],
          "delete": {"security": [], "responses": {"204": {"description": "gone"}}}
        }
      }
    }"##;

    #[test]
    fn openapi_operations_become_requests() {
        let p = parse(PETSTORE, None).unwrap();
        assert_eq!(p.format, "OpenAPI 3.0.3");
        assert_eq!(p.title, "Pets");
        assert_eq!(p.requests.len(), 3);
        let list = &p.requests[0];
        assert_eq!(list.name, "listPets");
        assert_eq!(list.base.host, "api.pets.test");
        assert_eq!(
            list.text,
            "GET /v1/pets?limit=20 HTTP/1.1\r\nHost: api.pets.test\r\nX-Trace: {{X-Trace}}\r\n\
             Authorization: Bearer {{bearer}}\r\nAccept: application/json\r\n\r\n"
        );
        let add = &p.requests[1];
        assert_eq!(add.name, "Add a pet");
        assert!(
            add.text
                .starts_with("POST /v1/pets?api_key={{key}} HTTP/1.1\r\n"),
            "{}",
            add.text
        );
        assert!(add.text.contains("Content-Type: application/json\r\n"));
        let body = add.text.split("\r\n\r\n").nth(1).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({"name": "Rex", "kind": "dog"})
        );
        assert!(
            add.text
                .contains(&format!("Content-Length: {}\r\n", body.len()))
        );
        let delete = &p.requests[2];
        assert_eq!(
            delete.text,
            "DELETE /v1/pets/{{petId}} HTTP/1.1\r\nHost: api.pets.test\r\nAccept: */*\r\n\r\n"
        );
    }

    #[test]
    fn a_base_url_replaces_the_server() {
        let p = parse(PETSTORE, Some("http://127.0.0.1:8080/api/")).unwrap();
        let r = &p.requests[2];
        assert_eq!((r.base.scheme, r.base.port), (Scheme::Http, 8080));
        assert!(
            r.text
                .starts_with("DELETE /api/pets/{{petId}} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n")
        );
        assert_eq!(r.base.url("/").as_deref(), Some("http://127.0.0.1:8080/"));
    }

    #[test]
    fn swagger_2_reads_host_base_path_and_forms() {
        let spec = r#"{
          "swagger": "2.0", "info": {"title": "Old"},
          "host": "old.test:8443", "basePath": "/api", "schemes": ["http", "https"],
          "securityDefinitions": {"basic": {"type": "basic"}},
          "security": [{"basic": []}],
          "paths": {"/login": {"post": {
            "consumes": ["application/x-www-form-urlencoded"],
            "parameters": [
              {"name": "user", "in": "formData", "type": "string", "default": "a b"},
              {"name": "pass", "in": "formData", "type": "string"}
            ]}}}
        }"#;
        let p = parse(spec, None).unwrap();
        assert_eq!(p.format, "Swagger 2.0");
        let r = &p.requests[0];
        assert_eq!(
            (r.base.scheme, r.base.port, r.base.host.as_str()),
            (Scheme::Https, 8443, "old.test")
        );
        assert_eq!(
            r.text,
            "POST /api/login HTTP/1.1\r\nHost: old.test:8443\r\nAuthorization: Basic {{basic}}\r\n\
             Accept: */*\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 24\r\n\r\n\
             user=a%20b&pass={{pass}}"
        );
    }

    #[test]
    fn postman_collections_keep_their_variables() {
        let collection = r#"{
          "info": {"name": "Shop", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
          "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}"}]},
          "variable": [{"key": "baseUrl", "value": "https://shop.test/api"}, {"key": "token", "value": "abc"}],
          "item": [
            {"name": "Orders", "item": [
              {"name": "Create", "request": {
                "method": "POST",
                "header": [{"key": "X-A", "value": "1"}, {"key": "X-Off", "value": "2", "disabled": true}],
                "url": {"raw": "{{baseUrl}}/orders?x=1"},
                "body": {"mode": "raw", "raw": "{\"sku\":\"{{sku}}\"}", "options": {"raw": {"language": "json"}}}
              }},
              {"name": "Login", "request": {
                "method": "POST",
                "auth": {"type": "basic", "basic": [{"key": "username", "value": "user"}, {"key": "password", "value": "pass"}]},
                "url": "shop.test/login",
                "body": {"mode": "urlencoded", "urlencoded": [{"key": "a", "value": "x y"}]}
              }}
            ]},
            {"name": "Upload", "request": {"method": "PUT", "url": "{{host}}/up",
              "body": {"mode": "formdata", "formdata": [{"key": "f", "type": "file", "src": "/tmp/x"}, {"key": "t", "value": "v"}]}}}
          ]
        }"#;
        let p = parse(collection, None).unwrap();
        assert_eq!(p.format, "Postman collection");
        assert_eq!(
            p.variables,
            vec![
                ("baseUrl".into(), "https://shop.test/api".into()),
                ("token".into(), "abc".into())
            ]
        );
        let names: Vec<&str> = p.requests.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Orders / Create", "Orders / Login", "Upload"]);
        let create = &p.requests[0];
        assert_eq!(
            create.text,
            "POST /api/orders?x=1 HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\r\nAuthorization: Bearer {{token}}\r\n\
             Content-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"sku\":\"{{sku}}\"}"
        );
        let login = &p.requests[1];
        assert_eq!(login.base.scheme, Scheme::Http);
        assert!(login.text.contains("Authorization: Basic dXNlcjpwYXNz\r\n"));
        assert!(login.text.ends_with("\r\n\r\na=x%20y"));
        let upload = &p.requests[2];
        assert_eq!(upload.base.host, "{{host}}");
        assert_eq!(upload.base.url("/"), None);
        assert!(upload.text.contains("name=\"t\"\r\n\r\nv\r\n"));
        assert!(p.warnings.iter().any(|w| w.contains("\"f\" was left out")));
    }

    #[test]
    fn huge_descriptions_stop_at_the_limit() {
        let mut paths = Map::new();
        for i in 0..(MAX_REQUESTS + 5) {
            paths.insert(format!("/p{i}"), json!({"get": {}}));
        }
        let spec =
            json!({"openapi": "3.1.0", "servers": [{"url": "https://a.test"}], "paths": paths});
        let p = parse(&spec.to_string(), None).unwrap();
        assert_eq!(p.requests.len(), MAX_REQUESTS);
        assert_eq!(p.warnings.len(), 1);
    }
}
