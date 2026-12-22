// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! XML and HTML: the text of elements with secret names
//! (`<password>…</password>`, `<wsse:Password>…`), attributes with secret
//! names, the value of an HTML input whose name is secret or whose type is
//! `password` (hidden CSRF fields included), the text of a `<textarea>` whose
//! name is secret, the `content` of a `<meta>`
//! whose name is secret (`<meta name="csrf-token" content="…">`), and CDATA
//! inside a secret element. Markup is matched by pattern, not
//! parsed, so nothing here expands entities or follows a DTD.

use std::sync::OnceLock;

use regex::Regex;

use crate::{Field, Origin, Vault, keys, reference_spans};

struct Res {
    element: Regex,
    cdata: Regex,
    attribute: Regex,
    input: Regex,
    input_name: Regex,
    input_value: Regex,
    textarea: Regex,
}

fn res() -> Option<&'static Res> {
    static RES: OnceLock<Option<Res>> = OnceLock::new();
    RES.get_or_init(|| {
        Some(Res {
            element: Regex::new(
                r"<(?:[A-Za-z_][\w.-]*:)?([A-Za-z_][\w.-]*)(?:\s[^<>]*)?>([^<]+)</",
            )
            .ok()?,
            cdata: Regex::new(
                r"<(?:[A-Za-z_][\w.-]*:)?([A-Za-z_][\w.-]*)(?:\s[^<>]*)?>\s*<!\[CDATA\[([\s\S]*?)\]\]>",
            )
            .ok()?,
            attribute: Regex::new(r#"\s([A-Za-z_][\w.:-]*)\s*=\s*("[^"<>]*"|'[^'<>]*')"#).ok()?,
            input: Regex::new(r"(?i)<(?:input|meta)\b[^<>]*>").ok()?,
            input_name: Regex::new(
                r#"(?i)\b(?:name|id|property|http-equiv)\s*=\s*["']?([^"'\s>]+)|\btype\s*=\s*["']?(password)\b"#,
            )
            .ok()?,
            // After a space or a quote: `data-value` is another attribute.
            input_value: Regex::new(
                r#"(?i)[\s"'](?:value|content)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)"#,
            )
            .ok()?,
            textarea: Regex::new(r"(?i)<textarea\b([^<>]*)>([^<]+)</textarea").ok()?,
        })
    })
    .as_ref()
}

fn hide_quoted(raw: &str, field: Field, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let quoted = raw.len() >= 2 && (raw.starts_with('"') || raw.starts_with('\''));
    if quoted {
        let q = &raw[..1];
        format!(
            "{q}{}{q}",
            vault.hide(&raw[1..raw.len() - 1], origin, field)
        )
    } else {
        vault.hide(raw, origin, field)
    }
}

pub(crate) fn redact(text: &str, origin: Option<&Origin>, vault: &mut Vault) -> String {
    let Some(res) = res() else {
        return crate::WITHHELD_UNAVAILABLE.to_owned();
    };
    let text = res
        .textarea
        .replace_all(text, |caps: &regex::Captures<'_>| {
            let name = res
                .input_name
                .captures_iter(&caps[1])
                .find_map(|c| c.get(1).filter(|n| keys::is_secret_name(n.as_str())));
            match name {
                Some(name) if !caps[2].trim().is_empty() => {
                    let field = Field::Markup(name.as_str().to_owned());
                    let start = caps[0].len() - "</textarea".len() - caps[2].len();
                    format!(
                        "{}{}{}",
                        &caps[0][..start],
                        vault.hide(&caps[2], origin, field),
                        &caps[0][start + caps[2].len()..]
                    )
                }
                _ => caps[0].to_owned(),
            }
        })
        .into_owned();
    // Inputs next: their `value` is secret because of a sibling attribute.
    let text = res
        .input
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let tag = &caps[0];
            let secret = res.input_name.captures_iter(tag).find_map(|c| {
                if c.get(2).is_some() {
                    return Some("password".to_owned());
                }
                c.get(1)
                    .map(|n| n.as_str().to_owned())
                    .filter(|n| keys::is_secret_name(n))
            });
            match secret {
                Some(name) => res
                    .input_value
                    .replace(tag, |v: &regex::Captures<'_>| {
                        let raw = &v[1];
                        let hidden = hide_quoted(raw, Field::Markup(name.clone()), origin, vault);
                        v[0].replacen(raw, &hidden, 1)
                    })
                    .into_owned(),
                None => tag.to_owned(),
            }
        })
        .into_owned();
    let text = res
        .attribute
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let name = &caps[1];
            if !keys::is_secret_name(name) || caps[2].contains(crate::REFERENCE_START) {
                return caps[0].to_owned();
            }
            let raw = &caps[2];
            let hidden = hide_quoted(raw, Field::Markup(name.to_owned()), origin, vault);
            caps[0].replacen(raw, &hidden, 1)
        })
        .into_owned();
    let text = res
        .cdata
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let whole = &caps[0];
            let (Some(name), Some(body)) = (caps.get(1), caps.get(2)) else {
                return whole.to_owned();
            };
            if !keys::is_secret_name(name.as_str())
                || body.as_str().trim().is_empty()
                || crate::is_reference(body.as_str())
            {
                return whole.to_owned();
            }
            let at = body.start() - caps.get(0).map_or(0, |m| m.start());
            let hidden = vault.hide(
                body.as_str(),
                origin,
                Field::Markup(name.as_str().to_owned()),
            );
            format!("{}{}{}", &whole[..at], hidden, &whole[at + body.len()..])
        })
        .into_owned();
    let spans = reference_spans(&text);
    res.element
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let whole = &caps[0];
            let (Some(name), Some(body)) = (caps.get(1), caps.get(2)) else {
                return whole.to_owned();
            };
            let inside = spans
                .iter()
                .any(|&(a, b)| body.start() < b && a < body.end());
            if inside || body.as_str().trim().is_empty() || !keys::is_secret_name(name.as_str()) {
                return whole.to_owned();
            }
            let raw = body.as_str();
            let trimmed = raw.trim();
            let lead = raw.len() - raw.trim_start().len();
            let hidden = vault.hide(trimmed, origin, Field::Markup(name.as_str().to_owned()));
            let at = body.start() - caps.get(0).map_or(0, |m| m.start());
            format!(
                "{}{}{}{}",
                &whole[..at + lead],
                hidden,
                &raw[lead + trimmed.len()..],
                &whole[at + raw.len()..]
            )
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> String {
        redact(text, None, &mut Vault::new())
    }

    #[test]
    fn soap_and_xml_secrets_are_hidden() {
        let out = run(
            "<Envelope><wsse:Username>bob</wsse:Username><wsse:Password Type=\"x\">hunter2</wsse:Password>\
             <apiKey>k-77</apiKey><item token='t-1'/></Envelope>",
        );
        assert!(out.contains(">bob<"));
        for s in ["hunter2", "k-77", "t-1"] {
            assert!(!out.contains(s), "{out}");
        }
        assert!(out.contains("<wsse:Password Type=\"x\">{{secret:"), "{out}");
    }

    #[test]
    fn a_data_value_does_not_shadow_the_value_and_a_textarea_is_read() {
        let out = run(
            r#"<input name="csrf_token" data-value="shown" value="c-9"><input name='api_key'data-value=1 value='k-8'>"#,
        );
        assert!(!out.contains("c-9") && !out.contains("k-8"), "{out}");
        let out = run(
            "<textarea rows=3 name=\"api_key\" class=x>\nk-77\n</textarea><textarea name=note>hello</textarea>",
        );
        assert!(!out.contains("k-77"), "{out}");
        assert!(out.contains("class=x>{{secret:"), "{out}");
        assert!(
            out.contains("<textarea name=note>hello</textarea>"),
            "{out}"
        );
    }

    #[test]
    fn html_inputs_with_secret_values_are_hidden() {
        let out = run(
            r#"<form><input type="hidden" name="csrf_token" value="c-9"><input name="q" value="shoes"><input type=password value=pw1 name=x></form>"#,
        );
        assert!(out.contains("value=\"shoes\""));
        assert!(!out.contains("c-9"), "{out}");
        assert!(!out.contains("pw1"), "{out}");
    }

    #[test]
    fn meta_tokens_and_cdata_are_hidden() {
        let out = run(
            r#"<head><meta name="csrf-token" content="m-1"><meta name="viewport" content="width=device-width"></head>"#,
        );
        assert!(!out.contains("m-1"), "{out}");
        assert!(out.contains("width=device-width"), "{out}");
        let out = run("<login><user>bob</user><password><![CDATA[c-2]]></password></login>");
        assert!(!out.contains("c-2"), "{out}");
        assert!(out.contains("<password><![CDATA[{{secret:"), "{out}");
        assert!(out.contains(">bob<"));
    }
}
