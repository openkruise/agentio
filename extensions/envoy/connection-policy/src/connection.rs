// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use crate::{
    policy::{self, Action},
    tcp,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const TCP_END_BEFORE_KEY: &[u8] = b"agentio.tcp_policy.end_before";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub profiles: Vec<Profile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub uid: String,
    #[serde(default)]
    sni_policy: policy::Policy,
    #[serde(default)]
    pub tcp_policy: tcp::Policy,
    #[serde(default)]
    pub proxy_managed: bool,
    #[serde(default)]
    pub proxy_outlets: Vec<ProxyOutlet>,
    #[serde(default)]
    proxy_sni_matches: Option<Vec<ProxySniMatch>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxySniMatch {
    #[serde(default)]
    sni: Vec<String>,
    #[serde(default)]
    ports: Vec<u16>,
}

impl ProxySniMatch {
    fn matches(&self, name: &str, port: Option<u16>) -> bool {
        if port.is_some_and(|port| !self.ports.is_empty() && !self.ports.contains(&port)) {
            return false;
        }
        self.sni.is_empty()
            || self.sni.iter().any(|pattern| {
                // EPE folds Unicode. Keep non-ASCII rule patterns conservative.
                let canonical = pattern.strip_suffix('.').unwrap_or(pattern);
                !canonical.is_ascii()
                    || canonical == "*"
                    || canonical.eq_ignore_ascii_case(name)
                    || (canonical.starts_with("*.") && policy::pattern_matches(pattern, name))
            })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyOutlet {
    #[serde(rename = "profileUID")]
    pub profile_uid: String,
    pub policy_version: String,
    pub rule: usize,
    #[serde(rename = "proxyURL")]
    pub proxy_url: String,
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let policy: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if policy
            .profiles
            .iter()
            .any(|p| p.uid.is_empty() || !p.tcp_policy.valid())
        {
            return Err("invalid connection policy".into());
        }
        Ok(policy)
    }

    pub fn start(&self, uid: &str) -> Result<usize, String> {
        self.profiles
            .iter()
            .position(|p| p.uid == uid)
            .ok_or_else(|| "policy continuation is unavailable".into())
    }

    pub fn evaluate_sni(
        &self,
        name: Option<&str>,
        target: SocketAddr,
    ) -> Result<(Action, Option<&str>), &'static str> {
        let result = self.evaluate_sni_ordinary(name, target)?;
        // An explicit SNI action already decided the connection in policy order.
        // Only fallthrough can send a proxy candidate down an implicit TLS path.
        if result.0 == Action::Fallthrough
            && name.is_some_and(|name| self.proxy_may_match_sni(name, Some(target.port())))
        {
            return Err("proxy_requires_tls_termination");
        }
        Ok(result)
    }

    pub fn proxy_managed(&self) -> bool {
        self.profiles.iter().any(|profile| profile.proxy_managed)
    }

    // Before HTTP inspection, path, method, headers and other rule conditions
    // are unknown. Old managed snapshots have no match projection.
    pub fn proxy_may_match_sni(&self, name: &str, port: Option<u16>) -> bool {
        let name = name.strip_suffix('.').unwrap_or(name);
        self.profiles
            .iter()
            .filter(|profile| profile.proxy_managed)
            .any(|profile| {
                profile
                    .proxy_sni_matches
                    .as_ref()
                    .is_none_or(|rules| rules.iter().any(|rule| rule.matches(name, port)))
            })
    }

    fn evaluate_sni_ordinary(
        &self,
        name: Option<&str>,
        target: SocketAddr,
    ) -> Result<(Action, Option<&str>), &'static str> {
        for profile in &self.profiles {
            let action = profile
                .sni_policy
                .evaluate(name, Some(u32::from(target.port())));
            if action == Action::Deny {
                return Err("sni_policy_denied");
            }
            if action != Action::Fallthrough {
                return Ok((action, Some(&profile.uid)));
            }
            if let Some(allow) = profile.tcp_policy.evaluate(target) {
                return if allow {
                    Ok((Action::Fallthrough, None))
                } else {
                    Err("tcp_policy_denied")
                };
            }
        }
        Ok((Action::Fallthrough, None))
    }

    pub fn permits(&self, target: SocketAddr, end: usize) -> bool {
        self.profiles[..end]
            .iter()
            .find_map(|p| p.tcp_policy.evaluate(target))
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_candidates_require_termination_and_unrelated_sni_keeps_policy_action() {
        for action in ["SNI_ACTION_PASSTHROUGH", "SNI_ACTION_TLS_TERMINATION"] {
            let value = serde_json::json!({"profiles":[
                {"uid":"tls", "sniPolicy":{"rules":[
                    {"match":{"sni":["*.inspect.test"]},"action":action},
                    {"match":{"sni":["ordinary.test"]},"action":"SNI_ACTION_PASSTHROUGH"}
                ]}},
                {"uid":"proxy", "proxyManaged":true,
                 "proxySniMatches":[{"sni":["*.INSPECT.test."],"ports":[443]}, {"sni":["other.test"]}],
                 "sniPolicy":{"rules":[{"match":{"sni":["*.inspect.test"],"ports":[443]},
                    "action":"SNI_ACTION_TLS_TERMINATION"}]}}
            ]});
            let policy = Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
            let destination = "203.0.113.1:443".parse().unwrap();
            let result = policy.evaluate_sni(Some("a.b.inspect.test."), destination);
            assert_eq!(
                result,
                Ok((
                    if action == "SNI_ACTION_TLS_TERMINATION" {
                        Action::Terminate
                    } else {
                        Action::Passthrough
                    },
                    Some("tls"),
                ))
            );
            assert_eq!(
                policy.evaluate_sni(Some("unmatched.test"), destination),
                Ok((Action::Fallthrough, None))
            );
            assert_eq!(
                policy.evaluate_sni(Some("ordinary.test"), destination),
                Ok((Action::Passthrough, Some("tls")))
            );
            assert_eq!(
                policy.evaluate_sni(Some("other.test"), destination),
                Err("proxy_requires_tls_termination")
            );
            assert_eq!(
                policy.evaluate_sni(
                    Some("a.b.inspect.test"),
                    "203.0.113.1:8443".parse().unwrap()
                ),
                if action == "SNI_ACTION_TLS_TERMINATION" {
                    Ok((Action::Terminate, Some("tls")))
                } else {
                    Ok((Action::Passthrough, Some("tls")))
                }
            );
            let mut reversed = value;
            reversed["profiles"].as_array_mut().unwrap().reverse();
            let policy = Policy::parse(&serde_json::to_vec(&reversed).unwrap()).unwrap();
            assert_eq!(
                policy.evaluate_sni(Some("a.b.inspect.test"), destination),
                Ok((Action::Terminate, Some("proxy")))
            );
        }
    }

    #[test]
    fn empty_proxy_candidates_preserve_tls_and_missing_candidates_fail_closed() {
        let mut profile = serde_json::json!({"uid":"proxy", "proxyManaged":true});
        let destination = "203.0.113.1:443".parse().unwrap();
        for (complete, expected) in [
            (false, Err("proxy_requires_tls_termination")),
            (true, Ok((Action::Fallthrough, None))),
        ] {
            if complete {
                profile["proxySniMatches"] = serde_json::json!([]);
            }
            let value = serde_json::json!({"profiles":[&profile]});
            let policy = Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
            assert_eq!(
                policy.proxy_may_match_sni("api.example.com", None),
                !complete
            );
            assert_eq!(
                policy.evaluate_sni(Some("api.example.com"), destination),
                expected
            );
        }
    }

    #[test]
    fn tcp_priority_and_sni_bypass_are_profile_scoped() {
        for (action, expected) in [
            ("TCP_ACTION_DENY", Err("tcp_policy_denied")),
            ("TCP_ACTION_ALLOW", Ok((Action::Fallthrough, None))),
        ] {
            let value = serde_json::json!({"profiles":[
                {"uid":"a","tcpPolicy":{"rules":[{"name":"first","match":[{"cidrs":["10.0.0.0/8"]}],"action":action}]}},
                {"uid":"b","sniPolicy":{"rules":[{"match":{"sni":["*"]},"action":"SNI_ACTION_PASSTHROUGH"}]},
                 "tcpPolicy":{"rules":[{"name":"own-deny","match":[{}],"action":"TCP_ACTION_DENY"}]}}
            ]});
            let p = Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
            assert_eq!(
                p.evaluate_sni(Some("api.test"), "10.1.2.3:443".parse().unwrap()),
                expected
            );
            assert_eq!(
                p.evaluate_sni(Some("api.test"), "203.0.113.8:443".parse().unwrap()),
                Ok((Action::Passthrough, Some("b")))
            );
            assert_eq!(
                p.evaluate_sni(None, "10.1.2.3:443".parse().unwrap()),
                expected
            );
            assert_eq!(
                p.evaluate_sni(None, "203.0.113.8:443".parse().unwrap()),
                Ok((Action::Passthrough, Some("b")))
            );
            // SNI changed the address: recheck A, while bypassing only B's TCP rules.
            assert_eq!(
                p.permits("10.1.2.3:443".parse().unwrap(), 1),
                action == "TCP_ACTION_ALLOW"
            );
        }
    }
}
