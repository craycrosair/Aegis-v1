// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Which names (headers, cookies, form fields, JSON keys, XML elements) hold a
//! secret. Matching ignores case and the separators people put in names, so
//! `X-Api-Key`, `api_key`, `apiKey` and `API.KEY` are the same name.

/// A name, lower case, with `-`, `_`, `.`, spaces and brackets removed.
pub(crate) fn normalise(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.' | ' ' | '[' | ']' | '$' | '@'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Parts that make any name secret wherever they appear in it.
const CONTAINS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "signingkey",
    "encryptionkey",
    "clientkey",
    "masterkey",
    "credential",
    "session",
    "sessid",
    "csrf",
    "xsrf",
    "cookie",
    "jwt",
    "bearer",
    "authorization",
    "authkey",
    "otpcode",
];

/// Names that are secret only as a whole name or at the end of a longer one
/// (`pass`, `userpass`, `adminpwd`), so `passenger` or `pinned` are not.
const SUFFIX: &[&str] = &[
    "sid",
    "pass",
    "passcode",
    "pwd",
    "pw",
    "pin",
    "otp",
    "auth",
    "sig",
    "signature",
    "mfa",
    "totp",
];

/// Names that are secret when they start with these (`passConfirm`,
/// `pwdNew`), however they go on.
const PREFIX: &[&str] = &["passw", "passc", "passconf", "pwd", "otp"];

/// Names that are secret only exactly.
const EXACT: &[&str] = &["key", "assertion", "samlresponse"];

/// A normalised name without the digits at its end: `pass1` is `pass`,
/// `xhubsignature256` is `xhubsignature`.
fn stem(n: &str) -> &str {
    n.trim_end_matches(|c: char| c.is_ascii_digit())
}

/// Whether a field, parameter or key with this name holds a secret.
#[must_use]
pub fn is_secret_name(name: &str) -> bool {
    let n = normalise(name);
    if n.is_empty() {
        return false;
    }
    let s = stem(&n);
    CONTAINS.iter().any(|p| n.contains(p))
        || SUFFIX.iter().any(|x| n.ends_with(x) || s.ends_with(x))
        || PREFIX.iter().any(|p| n.starts_with(p))
        || EXACT.contains(&n.as_str())
        || EXACT.contains(&s)
}

/// Headers whose whole value is a credential, beyond those [`is_secret_name`]
/// already covers.
const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxyauthorization",
    "cookie",
    "setcookie",
    "xamzsecuritytoken",
    "xgoogapikey",
    "ocpapimsubscriptionkey",
];

/// Headers that look like secrets by name but are not (they describe, they
/// do not carry).
const NOT_SECRET_HEADERS: &[&str] = &[
    "wwwauthenticate",
    "proxyauthenticate",
    "accesscontrolallowcredentials",
    "accesscontrolexposeheaders",
    "accesscontrolallowheaders",
    "accesscontrolrequestheaders",
    "vary",
    "authenticationinfo",
];

/// Whether a header's value is a credential. Beyond the names
/// [`is_secret_name`] knows, any header whose name ends in `key` or
/// `signature` (`X-Key`, `X-Functions-Key`, `X-Hub-Signature-256`) carries
/// one: such headers hold API keys and webhook signatures.
#[must_use]
pub fn is_secret_header(name: &str) -> bool {
    let n = normalise(name);
    if NOT_SECRET_HEADERS.contains(&n.as_str()) {
        return false;
    }
    let s = stem(&n);
    SECRET_HEADERS.contains(&n.as_str())
        || s.ends_with("key")
        || s.ends_with("signature")
        || is_secret_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names_in_their_usual_spellings() {
        for name in [
            "password",
            "Password",
            "PASSWD",
            "user_password",
            "pass",
            "pwd",
            "userPass",
            "api_key",
            "apiKey",
            "X-Api-Key",
            "client_secret",
            "clientSecret",
            "access_token",
            "refresh-token",
            "id_token",
            "csrfmiddlewaretoken",
            "authenticity_token",
            "_csrf",
            "XSRF-TOKEN",
            "PHPSESSID",
            "JSESSIONID",
            "ASP.NET_SessionId",
            "session",
            "sessionid",
            "connect.sid",
            "sid",
            "jwt",
            "otp",
            "pin",
            "mfa",
            "totp",
            "key",
            "private_key",
            "aws_secret_access_key",
            "passphrase",
            "credentials",
            "x-auth-token",
            "signature",
            "sig",
            "SAMLResponse",
            "pass1",
            "pass2",
            "pw",
            "newPw",
            "passcode",
            "pass_confirm",
            "pwdNew",
            "pin2",
            "otp_code",
        ] {
            assert!(is_secret_name(name), "{name} should be secret");
        }
    }

    #[test]
    fn ordinary_names_are_not_secret() {
        for name in [
            "user",
            "username",
            "email",
            "q",
            "search",
            "page",
            "passenger",
            "pinned",
            "keyword",
            "monkey",
            "id",
            "name",
            "title",
            "redirect",
            "lang",
            "compass_heading",
            "code",
            "status",
            "hash",
            "passport",
            "passage",
            "page2",
            "opinion",
        ] {
            assert!(!is_secret_name(name), "{name} should not be secret");
        }
    }

    #[test]
    fn secret_headers_but_not_challenges() {
        for name in [
            "Authorization",
            "proxy-authorization",
            "COOKIE",
            "Set-Cookie",
            "X-API-Key",
            "X-Auth-Token",
            "x-csrf-token",
            "X-Amz-Security-Token",
            "X-Key",
            "X-Functions-Key",
            "X-Hub-Signature-256",
            "Signature",
        ] {
            assert!(is_secret_header(name), "{name}");
        }
        for name in [
            "WWW-Authenticate",
            "Access-Control-Allow-Credentials",
            "Content-Type",
            "Host",
            "Vary",
        ] {
            assert!(!is_secret_header(name), "{name}");
        }
    }
}
