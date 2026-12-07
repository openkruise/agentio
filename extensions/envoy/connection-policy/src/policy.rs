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
    #[serde(default, rename = "proxyAddress")]
    proxy: Option<ProxyAddress>,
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
    pub fn has_proxy_rule(&self) -> bool {
        self.rules.iter().any(|rule| rule.proxy.is_some())
    }

    pub fn evaluate(&self, sni: Option<&str>, port: Option<u32>) -> Action {
        let name = sni.unwrap_or("");
        let name = name.strip_suffix('.').unwrap_or(name);
        self.rules
            .iter()
            .find(|r| {
                (r.r#match.ports.is_empty() || port.is_some_and(|p| r.r#match.ports.contains(&p)))
                    && r.r#match.sni.iter().any(|p| pattern_matches(p, name))
            })
            .map_or(Action::Fallthrough, |r| {
                // Keep forced proxy separate from ordinary passthrough, so
                // the listener can enforce native capability before routing.
                if r.proxy.is_some() {
                    Action::ProxyPassthrough
                } else {
                    r.action
                }
            })
    }

    pub fn proxy(&self, sni: &str, port: u16) -> Option<&ProxyAddress> {
        let sni = sni.strip_suffix('.').unwrap_or(sni);
        self.rules
            .iter()
            .find(|r| {
                (r.r#match.ports.is_empty() || r.r#match.ports.contains(&u32::from(port)))
                    && r.r#match.sni.iter().any(|p| pattern_matches(p, sni))
            })
            .and_then(|r| r.proxy.as_ref())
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
    fn proxy_rule_has_distinct_action_and_preserves_tls_identity_at_any_port() {
        for require_tls in [false, true] {
            let policy: Policy = serde_json::from_value(serde_json::json!({"rules":[{
                "match":{"sni":["*.example.test"],"ports":[8443]},"action":"SNI_ACTION_PASSTHROUGH",
                "proxyAddress":{"host":"proxy.test","port":80,"requireTls":require_tls}
            }]}))
            .unwrap();
            assert_eq!(
                policy.evaluate(Some("origin.example.test"), Some(8443)),
                Action::ProxyPassthrough
            );
            assert_eq!(
                policy.evaluate(Some("origin.example.test"), Some(443)),
                Action::Fallthrough
            );
            assert_eq!(
                policy
                    .proxy("origin.example.test", 8443)
                    .unwrap()
                    .require_tls,
                require_tls
            );
            assert_eq!(
                policy
                    .proxy("ORIGIN.EXAMPLE.TEST.", 8443)
                    .unwrap()
                    .require_tls,
                require_tls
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
            ("", Action::Deny),
        ] {
            assert_eq!(policy.evaluate(Some(name), None), want, "{name}");
        }
        assert_eq!(policy.evaluate(None, None), Action::Deny);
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
                assert_eq!(policy.evaluate(name, Some(443)), expected);
                assert_eq!(policy.evaluate(name, Some(8443)), Action::Fallthrough);
                assert_eq!(policy.evaluate(name, None), Action::Fallthrough);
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
                policy.evaluate(Some("different.test"), None),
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
            assert_eq!(policy.evaluate(name, port), want, "{name:?}:{port:?}");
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
