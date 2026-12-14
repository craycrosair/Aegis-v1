// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Environments: the operator's named sets of variables, and writing them
//! into a Repeater request where it says `{{name}}`.
//!
//! Only `{{name}}` with a valid variable name is a marker; anything else
//! between braces, such as a template-injection payload like `{{7*7}}`, is
//! sent as written. A marker the active environment does not set is also
//! sent as written, and the result names it, so nothing changes silently.
//! A value is written once and never searched for further markers.

use aegis_model::{EnvVariable, EnvironmentView, Environments, ErrorCode, ProjectId};
use aegis_store::{Environment, StoreError, Variable, valid_variable_name};

use crate::{Aegis, Result, error, from_store};

/// Writes the variables into `text`. `used` and `unset` collect names across
/// calls, so the host and the request share one report.
pub(crate) fn expand(
    text: &str,
    variables: &[Variable],
    used: &mut Vec<String>,
    unset: &mut Vec<String>,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = &after[..end];
        if valid_variable_name(name) {
            if let Some(v) = variables.iter().find(|v| v.name == name) {
                out.push_str(&v.value);
                if !used.iter().any(|u| u == name) {
                    used.push(name.to_owned());
                }
            } else {
                out.push_str(&rest[start..start + 2 + end + 2]);
                if !unset.iter().any(|u| u == name) {
                    unset.push(name.to_owned());
                }
            }
            rest = &after[end + 2..];
        } else {
            // Not a marker: keep the first brace and look again after it, so
            // `{{{name}}}` still finds `{{name}}`.
            out.push('{');
            rest = &rest[start + 1..];
        }
    }
    out.push_str(rest);
    out
}

fn view(env: Environment) -> EnvironmentView {
    EnvironmentView {
        id: env.id,
        name: env.name,
        variables: env
            .variables
            .into_iter()
            .map(|v| EnvVariable {
                name: v.name,
                value: v.value,
                secret: v.secret,
            })
            .collect(),
    }
}

fn stored(env: EnvironmentView) -> Result<Environment> {
    Environment {
        id: env.id,
        name: env.name,
        active: false,
        variables: env
            .variables
            .into_iter()
            .map(|v| Variable {
                name: v.name,
                value: v.value,
                secret: v.secret,
            })
            .collect(),
    }
    .normalized()
    .map_err(|reason| error(ErrorCode::InvalidInput, reason))
}

impl Aegis {
    /// Every environment and which is active.
    pub fn environments(&self, id: &ProjectId) -> Result<Environments> {
        let all = self.db(id)?.environments().map_err(from_store)?;
        Ok(Environments {
            active: all.iter().find(|e| e.active).map(|e| e.id),
            environments: all.into_iter().map(view).collect(),
        })
    }

    /// Saves an environment (a new one when its id is 0) with its variables.
    pub fn environment_save(&self, id: &ProjectId, env: EnvironmentView) -> Result<Environments> {
        let result = (|| {
            let env = stored(env)?;
            let db = self.db(id)?;
            if env.id == 0
                && db.environments().map_err(from_store)?.len() >= aegis_store::MAX_ENVIRONMENTS
            {
                return Err(error(
                    ErrorCode::LimitExceeded,
                    "a project can have at most 50 environments",
                ));
            }
            db.save_environment(env).map_err(|e| match e {
                StoreError::NameTaken => error(
                    ErrorCode::InvalidInput,
                    "another environment already has that name",
                ),
                other => from_store(other),
            })?;
            self.environments(id)
        })();
        self.audited("environment_save", Some(id), result)
    }

    pub fn environment_delete(&self, id: &ProjectId, environment_id: i64) -> Result<Environments> {
        let result = self
            .db(id)
            .and_then(|db| db.delete_environment(environment_id).map_err(from_store))
            .and_then(|()| self.environments(id));
        self.audited("environment_delete", Some(id), result)
    }

    /// Makes one environment active, or none.
    pub fn environment_set_active(
        &self,
        id: &ProjectId,
        environment_id: Option<i64>,
    ) -> Result<Environments> {
        let result = self
            .db(id)
            .and_then(|db| {
                db.set_active_environment(environment_id)
                    .map_err(from_store)
            })
            .and_then(|()| self.environments(id));
        self.audited("environment_set_active", Some(id), result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(name: &str, value: &str) -> Variable {
        Variable {
            name: name.to_owned(),
            value: value.to_owned(),
            secret: false,
        }
    }

    fn run(text: &str, vars: &[Variable]) -> (String, Vec<String>, Vec<String>) {
        let (mut used, mut unset) = (Vec::new(), Vec::new());
        let out = expand(text, vars, &mut used, &mut unset);
        (out, used, unset)
    }

    #[test]
    fn writes_known_variables_and_reports_them_once() {
        let vars = [var("token", "abc"), var("host", "shop.test")];
        let (out, used, unset) = run(
            "GET /{{token}}/{{token}} HTTP/1.1\r\nHost: {{host}}\r\n\r\n",
            &vars,
        );
        assert_eq!(out, "GET /abc/abc HTTP/1.1\r\nHost: shop.test\r\n\r\n");
        assert_eq!(used, ["token", "host"]);
        assert!(unset.is_empty());
    }

    #[test]
    fn leaves_payloads_and_unknown_markers_as_written() {
        let vars = [var("a", "1")];
        let (out, used, unset) = run("x={{7*7}}&y={{config}}&z={{ a }}&w={{a}}", &vars);
        assert_eq!(out, "x={{7*7}}&y={{config}}&z={{ a }}&w=1");
        assert_eq!(used, ["a"]);
        assert_eq!(unset, ["config"]);
    }

    #[test]
    fn values_are_not_expanded_again_and_edges_hold() {
        let vars = [var("a", "{{b}}"), var("b", "no")];
        assert_eq!(run("{{a}}", &vars).0, "{{b}}");
        assert_eq!(run("{{{a}}}", &vars).0, "{{{b}}}");
        assert_eq!(run("open {{a", &vars).0, "open {{a");
        assert_eq!(run("", &vars).0, "");
        assert_eq!(run("ü{{a}}ü", &vars).0, "ü{{b}}ü");
    }
}
