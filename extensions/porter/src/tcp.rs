// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use crate::wire::agentio::security::{TcpAction, TcpMatch, TcpPolicy};
use anyhow::{Context, Result, ensure};
use std::net::IpAddr;

#[derive(Debug, serde::Serialize)]
pub struct Policy {
    rules: Vec<Rule>,
}
#[derive(Debug, serde::Serialize)]
struct Rule {
    name: String,
    action: &'static str,
    #[serde(rename = "match")]
    clauses: Vec<TcpMatch>,
}

impl Policy {
    pub fn compile(value: TcpPolicy) -> Result<Self> {
        let mut rules = Vec::new();
        for mut rule in value.rules {
            let action = TcpAction::try_from(rule.action)?;
            ensure!(action != TcpAction::Unspecified, "unspecified TCP action");
            ensure!(!rule.r#match.is_empty(), "TCP rule requires match");
            for clause in &mut rule.r#match {
                ensure!(
                    clause.ports.iter().all(|p| (1..=65535).contains(p)),
                    "invalid TCP port"
                );
                // Porter forwards CIDRs as text on every CONNECT. Canonicalize
                // once per xDS update, leaving destination matching to Envoy.
                for cidr in &mut clause.cidrs {
                    let (ip, length) = cidr.split_once('/').context("invalid CIDR")?;
                    let ip: IpAddr = ip.parse()?;
                    let length: u8 = length.parse()?;
                    ensure!(
                        length <= if ip.is_ipv4() { 32 } else { 128 },
                        "invalid prefix length"
                    );
                    ensure!(ip.to_canonical() == ip, "IPv4-mapped CIDR is unsupported");
                    *cidr = format!("{ip}/{length}");
                }
            }
            rules.push(Rule {
                name: rule.name,
                action: action.as_str_name(),
                clauses: rule.r#match,
            });
        }
        Ok(Self { rules })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::agentio::security::TcpRule;
    #[test]
    fn validates_and_projects_tcp_rules() {
        let rules = vec![
            TcpRule {
                name: "allow".into(),
                action: TcpAction::Allow as i32,
                r#match: vec![TcpMatch {
                    cidrs: vec!["10.1.0.0/16".into()],
                    ports: vec![443],
                }],
            },
            TcpRule {
                name: "deny".into(),
                action: TcpAction::Deny as i32,
                r#match: vec![TcpMatch {
                    cidrs: vec!["10.0.0.0/8".into(), "fc00::/7".into()],
                    ports: vec![],
                }],
            },
        ];
        let mut input = rules.clone();
        input[1].r#match[0].cidrs[1] = "fc00:0:0::/07".into();
        let policy = Policy::compile(TcpPolicy { rules: input }).unwrap();
        assert_eq!(
            serde_json::to_value(Policy::compile(TcpPolicy::default()).unwrap()).unwrap(),
            serde_json::json!({"rules": []})
        );
        assert_eq!(
            serde_json::to_value(policy).unwrap(),
            serde_json::json!({
                "rules":[
                    {"name":"allow","action":"TCP_ACTION_ALLOW","match":[{"cidrs":["10.1.0.0/16"],"ports":[443]}]},
                    {"name":"deny","action":"TCP_ACTION_DENY","match":[{"cidrs":["10.0.0.0/8","fc00::/7"],"ports":[]}]}
                ]
            })
        );
        for cidr in ["invalid", "10.0.0.0/33", "::ffff:10.0.0.0/120"] {
            let mut bad = rules.clone();
            bad[0].r#match[0].cidrs = vec![cidr.into()];
            assert!(Policy::compile(TcpPolicy { rules: bad }).is_err());
        }
    }
}
