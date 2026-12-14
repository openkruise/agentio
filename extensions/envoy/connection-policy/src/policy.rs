// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Deserializer, de::Error};

/// Canonical enum names from api/extensions/v1/snipolicy.proto.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    #[serde(rename = "SNI_ACTION_TLS_TERMINATION")]
    Terminate,
    #[serde(rename = "SNI_ACTION_PASSTHROUGH")]
    Passthrough,
    #[serde(rename = "SNI_ACTION_DENY")]
    Deny,
    #[serde(skip)]
    Cleartext,
    #[serde(skip)]
    Fallthrough,
}

impl Action {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Terminate => b"terminate",
            Self::Passthrough => b"passthrough",
            Self::Deny => b"deny",
            Self::Cleartext => b"cleartext",
            Self::Fallthrough => b"fallthrough",
        }
    }
}

/// Compiled once per listener. Envoy gives exact names priority, then the
/// longest suffix wildcard, then the longest prefix wildcard, then "*".
#[derive(Default)]
pub struct GatewayHosts {
    exact: std::collections::HashMap<String, Action>,
    suffixes: Vec<(String, Action)>,
    prefixes: Vec<(String, Action)>,
    wildcard: Option<Action>,
    pub dynamic: bool,
}

impl GatewayHosts {
    pub fn new(include: Vec<String>, exclude: Vec<String>, dynamic: bool) -> Self {
        let mut hosts = Self {
            dynamic,
            ..Self::default()
        };
        // Equal patterns always go to the exclusion. Dynamic mode only checks
        // exclusions after a policy has already selected termination.
        for (names, action) in [(exclude, Action::Passthrough), (include, Action::Terminate)] {
            if dynamic && action == Action::Terminate {
                continue;
            }
            for mut name in names {
                name.make_ascii_lowercase();
                if dynamic && name.ends_with('.') {
                    name.pop();
                }
                if name == "*" {
                    hosts.wildcard.get_or_insert(action);
                } else if let Some(suffix) = name.strip_prefix('*') {
                    hosts.suffixes.push((suffix.to_owned(), action));
                } else if let Some(prefix) = name.strip_suffix('*') {
                    hosts.prefixes.push((prefix.to_owned(), action));
                } else {
                    hosts.exact.entry(name).or_insert(action);
                }
            }
        }
        for patterns in [&mut hosts.suffixes, &mut hosts.prefixes] {
            patterns.sort_by_key(|(pattern, _)| std::cmp::Reverse(pattern.len()));
        }
        hosts
    }

    pub fn select(&self, name: &str) -> Action {
        let name = if self.dynamic {
            name.strip_suffix('.').unwrap_or(name)
        } else {
            name
        };
        let name = name.to_ascii_lowercase();
        if let Some(action) = self.exact.get(&name) {
            return *action;
        }
        for (suffix, action) in &self.suffixes {
            if name.len() > suffix.len() && name.ends_with(suffix) {
                return *action;
            }
        }
        for (prefix, action) in &self.prefixes {
            if name.len() > prefix.len() && name.starts_with(prefix) {
                return *action;
            }
        }
        self.wildcard.unwrap_or(if self.dynamic {
            Action::Terminate
        } else {
            Action::Passthrough
        })
    }
}

/// JSON emitted by protojson.Marshal(SniTrafficPolicy). Rules retain source order.
#[derive(Debug, Default)]
pub struct Policy {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(default)]
    r#match: SniMatch,
    action: Action,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SniMatch {
    #[serde(default)]
    sni: Vec<String>,
    #[serde(default)]
    ports: Vec<u32>,
}

impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            #[serde(default)]
            rules: Vec<Rule>,
        }
        let policy = Self {
            rules: Input::deserialize(deserializer)?.rules,
        };
        // Validate the entire snapshot once, including rules after an early match.
        if policy
            .rules
            .iter()
            .flat_map(|r| &r.r#match.sni)
            .any(|p| !valid_pattern(p))
            || policy
                .rules
                .iter()
                .flat_map(|r| &r.r#match.ports)
                .any(|p| !(1..=65535).contains(p))
        {
            return Err(D::Error::custom("invalid SNI policy"));
        }
        Ok(policy)
    }
}

impl Policy {
    pub fn evaluate(&self, sni: Option<&str>, port: Option<u32>, dynamic: bool) -> Action {
        let name = sni.unwrap_or("");
        let name = name.strip_suffix('.').unwrap_or(name);
        self.rules
            .iter()
            .find(|r| {
                (dynamic || r.action != Action::Terminate)
                    && (r.r#match.ports.is_empty()
                        || port.is_some_and(|p| r.r#match.ports.contains(&p)))
                    && r.r#match.sni.iter().any(|p| pattern_matches(p, name))
            })
            .map_or(Action::Fallthrough, |r| r.action)
    }
}

// Preserve Agentio/ztunnel suffix semantics: *.example.com matches a.b.example.com.
pub fn pattern_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern);
    pattern == "*"
        || pattern.eq_ignore_ascii_case(name)
        || pattern.strip_prefix('*').is_some_and(|suffix| {
            name.len() > suffix.len()
                && name
                    .get(name.len() - suffix.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        })
}

pub fn valid_pattern(pattern: &str) -> bool {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern);
    if pattern == "*" {
        return true;
    }
    let name = pattern.strip_prefix("*.").unwrap_or(pattern);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORDERED: &str = r#"{"rules":[
      {"match":{"sni":["skip.example.com"]},"action":"SNI_ACTION_PASSTHROUGH"},
      {"match":{"sni":["other.test","*.Example.COM."]},"action":"SNI_ACTION_TLS_TERMINATION"},
      {"match":{"sni":["*"]},"action":"SNI_ACTION_DENY"}
    ]}"#;

    #[test]
    fn preserves_agentio_order_suffix_and_normalization() {
        let policy: Policy = serde_json::from_str(ORDERED).unwrap();
        for (name, want) in [
            ("SKIP.EXAMPLE.COM.", Action::Passthrough),
            ("www.example.com", Action::Terminate),
            ("a.b.example.com", Action::Terminate),
            ("OTHER.TEST", Action::Terminate),
            ("example.com", Action::Deny),
            ("badexample.com", Action::Deny),
            ("example.com.evil", Action::Deny),
            ("", Action::Deny),
        ] {
            assert_eq!(policy.evaluate(Some(name), None, true), want, "{name}");
        }
        assert_eq!(policy.evaluate(None, None, true), Action::Deny);
    }

    #[test]
    fn catch_all_tls_matches_missing_sni_and_preserves_ports() {
        for (action, expected) in [
            ("SNI_ACTION_DENY", Action::Deny),
            ("SNI_ACTION_PASSTHROUGH", Action::Passthrough),
            ("SNI_ACTION_TLS_TERMINATION", Action::Terminate),
        ] {
            let policy: Policy = serde_json::from_value(serde_json::json!({"rules":[
                {"match":{"sni":["exact.test", "*.example.com"]},"action":"SNI_ACTION_DENY"},
                {"match":{"sni":["*"],"ports":[443]},"action":action}
            ]}))
            .unwrap();
            for name in [None, Some("")] {
                assert_eq!(policy.evaluate(name, Some(443), true), expected);
                assert_eq!(policy.evaluate(name, Some(8443), true), Action::Fallthrough);
                assert_eq!(policy.evaluate(name, None, true), Action::Fallthrough);
            }
        }
    }

    #[test]
    fn empty_and_no_match_fall_through() {
        for json in [
            "{}",
            r#"{"rules":[]}"#,
            r#"{"rules":[{"match":{"sni":["exact.test"]},"action":"SNI_ACTION_TLS_TERMINATION"}]}"#,
        ] {
            let policy: Policy = serde_json::from_str(json).unwrap();
            assert_eq!(
                policy.evaluate(Some("different.test"), None, true),
                Action::Fallthrough
            );
        }
    }

    #[test]
    fn original_destination_port_restricts_each_ordered_match() {
        let policy: Policy = serde_json::from_str(r#"{"rules":[
          {"match":{"sni":["skip.example.com"],"ports":[443,8443]},"action":"SNI_ACTION_PASSTHROUGH"},
          {"match":{"sni":["*.example.com"],"ports":[443]},"action":"SNI_ACTION_TLS_TERMINATION"},
          {"match":{"sni":["*"]},"action":"SNI_ACTION_DENY"}
        ]}"#).unwrap();
        for (name, port, want) in [
            (Some("skip.example.com"), Some(443), Action::Passthrough),
            (Some("skip.example.com"), Some(8443), Action::Passthrough),
            (Some("skip.example.com"), Some(9443), Action::Deny),
            (Some("api.example.com"), Some(443), Action::Terminate),
            (Some("api.example.com"), Some(8443), Action::Deny),
            (Some("api.example.com"), None, Action::Deny),
            (None, Some(443), Action::Deny),
        ] {
            assert_eq!(policy.evaluate(name, port, true), want, "{name:?}:{port:?}");
        }
    }

    #[test]
    fn invalid_later_port_rejects_entire_policy() {
        for port in [0, 65536] {
            assert!(
                serde_json::from_value::<Policy>(serde_json::json!({"rules":[
                    {"match":{"sni":["*"]},"action":"SNI_ACTION_PASSTHROUGH"},
                    {"match":{"sni":["*"],"ports":[port]},"action":"SNI_ACTION_DENY"}
                ]}))
                .is_err()
            );
        }
    }

    #[test]
    fn invalid_contract_is_not_an_empty_policy() {
        for json in [
            r#"{"policies":[]}"#,
            r#"{"rules":[{}]}"#,
            r#"{"rules":[{"action":"SNI_ACTION_UNSPECIFIED"}]}"#,
            r#"{"rules":[{"action":"cleartext"}]}"#,
            r#"{"rules":[{"action":99}]}"#,
            r#"{"rules":[{"action":"SNI_ACTION_DENY","match":{"host":["*"]}}]}"#,
        ] {
            assert!(serde_json::from_str::<Policy>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn invalid_later_pattern_rejects_the_entire_policy() {
        for pattern in [
            "",
            "foo*",
            "*bad.example",
            "*.example..",
            "a..b",
            "-bad.test",
            "bad-.test",
            "é.test",
        ] {
            let json = serde_json::json!({"rules":[
                {"match":{"sni":["*"]},"action":"SNI_ACTION_PASSTHROUGH"},
                {"match":{"sni":[pattern]},"action":"SNI_ACTION_TLS_TERMINATION"}
            ]});
            assert!(serde_json::from_value::<Policy>(json).is_err(), "{pattern}");
        }
    }
}
