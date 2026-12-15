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
    #[serde(skip)]
    ProxyPassthrough,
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
            Self::ProxyPassthrough => b"proxy",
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

/// Porter's `sniPolicy` projection of `agentio.security.SniPolicy`, in rule order.
#[derive(Debug, Default)]
pub struct Policy {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    r#match: SniMatch,
    pub action: Action,
    #[serde(default, rename = "proxyAddress")]
    pub proxy: Option<ProxyAddress>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyAddress {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub require_tls: bool,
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
        if policy.rules.iter().any(|r| {
            r.proxy.as_ref().is_some_and(|proxy| {
                r.action != Action::Passthrough
                    || proxy.port == 0
                    || proxy.host.is_empty()
                    || proxy.host.contains(['%', '/', '@', ' ', '\\'])
            })
        }) {
            return Err(D::Error::custom("invalid SNI proxy"));
        }
        Ok(policy)
    }
}

impl Policy {
    pub fn matching_rule(&self, sni: Option<&str>, port: Option<u32>) -> Option<&Rule> {
        let name = sni.unwrap_or("");
        let name = name.strip_suffix('.').unwrap_or(name);
        self.rules.iter().find(|rule| {
            (rule.r#match.ports.is_empty() || port.is_some_and(|p| rule.r#match.ports.contains(&p)))
                && rule
                    .r#match
                    .sni
                    .iter()
                    .any(|pattern| pattern_matches(pattern, name))
        })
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

    #[test]
    fn proxy_rule_preserves_tls_requirement_on_the_matched_port() {
        for require_tls in [false, true] {
            let policy: Policy = serde_json::from_value(serde_json::json!({"rules":[{
                "match":{"sni":["*.example.test"],"ports":[8443]},"action":"SNI_ACTION_PASSTHROUGH",
                "proxyAddress":{"host":"proxy.test","port":80,"requireTls":require_tls}
            }]}))
            .unwrap();
            for name in ["origin.example.test", "ORIGIN.EXAMPLE.TEST."] {
                let rule = policy.matching_rule(Some(name), Some(8443)).unwrap();
                assert_eq!(rule.action, Action::Passthrough);
                assert_eq!(rule.proxy.as_ref().unwrap().require_tls, require_tls);
            }
            assert!(
                policy
                    .matching_rule(Some("origin.example.test"), Some(443))
                    .is_none()
            );
        }
        for action in ["SNI_ACTION_DENY", "SNI_ACTION_TLS_TERMINATION"] {
            assert!(
                serde_json::from_value::<Policy>(serde_json::json!({"rules":[{
                    "match":{"sni":["*"]},"action":action,
                    "proxyAddress":{"host":"proxy.test","port":80}
                }]}))
                .is_err()
            );
        }
    }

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
        ] {
            let rule = policy.matching_rule(Some(name), Some(443)).unwrap();
            assert_eq!(rule.action, want, "{name}");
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
            assert!(
                policy
                    .matching_rule(Some("different.test"), Some(443))
                    .is_none()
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
            ("skip.example.com", 443, Action::Passthrough),
            ("skip.example.com", 8443, Action::Passthrough),
            ("skip.example.com", 9443, Action::Deny),
            ("api.example.com", 443, Action::Terminate),
            ("api.example.com", 8443, Action::Deny),
        ] {
            let rule = policy.matching_rule(Some(name), Some(port)).unwrap();
            assert_eq!(rule.action, want, "{name}:{port}");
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
