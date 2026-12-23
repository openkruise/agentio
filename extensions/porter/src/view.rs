// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use crate::wire::agentio::security::{ProxyAddress, SniAction, SniMatch, SniRule, sni_rule::Proxy};
use serde::Serialize;

use anyhow::{Context, Result, bail};
use prost::Message;
use prost_types::{Any, Struct, Value, value::Kind};

use crate::tcp::Policy;
use crate::wire::{
    agentio::{
        extensions::{PolicyReference, PolicyResourceReference},
        sandbox::Sandbox,
        security::SecurityProfile,
    },
    istio::workload::{NetworkMode, Workload},
};

pub const WORKLOAD: &str = "type.googleapis.com/istio.workload.Workload";
pub const SECURITY_PROFILE: &str = "type.googleapis.com/agentio.security.SecurityProfile";
pub const SANDBOX: &str = "type.googleapis.com/agentio.sandbox.Sandbox";

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ResourceKind {
    Workload,
    Sandbox,
    SecurityProfile,
}

impl ResourceKind {
    pub const ALL: [Self; 3] = [Self::Workload, Self::Sandbox, Self::SecurityProfile];

    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Workload => 0,
            Self::Sandbox => 1,
            Self::SecurityProfile => 2,
        }
    }

    pub const fn type_url(self) -> &'static str {
        match self {
            Self::Workload => WORKLOAD,
            Self::Sandbox => SANDBOX,
            Self::SecurityProfile => SECURITY_PROFILE,
        }
    }

    pub fn from_type_url(type_url: &str) -> Option<Self> {
        match type_url {
            WORKLOAD => Some(Self::Workload),
            SANDBOX => Some(Self::Sandbox),
            SECURITY_PROFILE => Some(Self::SecurityProfile),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum View {
    Workload(WorkloadView),
    Sandbox(SandboxView),
    SecurityProfile(SecurityProfileView),
}

#[derive(Debug)]
pub struct WorkloadView {
    pub uid: String,
    pub name: String,
    pub namespace: String,
    pub principal: String,
    pub host_network: bool,
    pub profiles: Option<Vec<PolicyResourceReference>>,
}

#[derive(Debug)]
pub struct SandboxView {
    pub uid: String,
    pub workload_uid: String,
    pub profile: Option<SecurityProfileView>,
}

#[derive(Debug)]
pub struct SecurityProfileView {
    pub uid: String,
    pub connection_json: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionProfile<'a> {
    uid: &'a str,
    sni_policy: SniPolicy<'a>,
    tcp_policy: &'a Policy,
}

#[derive(Serialize)]
struct SniPolicy<'a> {
    rules: Vec<ConnectionRule<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionRule<'a> {
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    r#match: Option<&'a SniMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy_address: Option<&'a ProxyAddress>,
}

impl SecurityProfileView {
    fn compile(profile: SecurityProfile) -> Result<Self> {
        let sni = profile.sni_policy.unwrap_or_default();
        let tcp = Policy::compile(profile.tcp_policy.context("missing TCP policy")?)?;
        Ok(Self {
            connection_json: connection_profile_json(&profile.uid, &sni.rules, &tcp)?,
            uid: profile.uid,
        })
    }
}

// Serialize each resource once, before publishing the updated discovery snapshot.
pub fn connection_profile_json(uid: &str, sni: &[SniRule], tcp: &Policy) -> Result<String> {
    let mut rules = Vec::with_capacity(sni.len());
    for rule in sni {
        let action = SniAction::try_from(rule.action).context("invalid SNI action")?;
        if action == SniAction::Unspecified {
            bail!("unsupported SNI action");
        }
        rules.push(ConnectionRule {
            action: action.as_str_name(),
            r#match: rule.r#match.as_ref(),
            proxy_address: rule.proxy.as_ref().map(|Proxy::ProxyAddress(addr)| addr),
        });
    }
    Ok(serde_json::to_string(&ConnectionProfile {
        uid,
        sni_policy: SniPolicy { rules },
        tcp_policy: tcp,
    })?)
}

pub fn string(s: impl Into<String>) -> Value {
    Value {
        kind: Some(Kind::StringValue(s.into())),
    }
}

pub fn object(fields: impl IntoIterator<Item = (String, Value)>) -> Value {
    Value {
        kind: Some(Kind::StructValue(Struct {
            fields: fields.into_iter().collect(),
        })),
    }
}

pub fn list(values: Vec<Value>) -> Value {
    Value {
        kind: Some(Kind::ListValue(prost_types::ListValue { values })),
    }
}

fn matches(value: &Any, name: &str) -> bool {
    value.type_url.rsplit('/').next() == Some(name)
}

pub fn decode(kind: ResourceKind, value: &Any) -> Result<View> {
    if value.type_url != kind.type_url() {
        bail!(
            "incorrect resource type {}, expected {}",
            value.type_url,
            kind.type_url()
        );
    }
    match kind {
        ResourceKind::Workload => {
            let workload = Workload::decode(value.value.as_slice())?;
            let values: Vec<_> = workload
                .extensions
                .into_iter()
                .filter_map(|e| e.config)
                .collect();
            let principal =
                if !workload.trust_domain.is_empty() && !workload.service_account.is_empty() {
                    format!(
                        "spiffe://{}/ns/{}/sa/{}",
                        workload.trust_domain, workload.namespace, workload.service_account
                    )
                } else {
                    String::new()
                };
            Ok(View::Workload(WorkloadView {
                uid: workload.uid,
                name: workload.name,
                namespace: workload.namespace,
                principal,
                host_network: workload.network_mode == NetworkMode::HostNetwork as i32,
                profiles: profile_references(&values)?,
            }))
        }
        ResourceKind::Sandbox => {
            let sandbox = Sandbox::decode(value.value.as_slice())?;
            Ok(View::Sandbox(SandboxView {
                uid: sandbox.uid,
                workload_uid: sandbox.attester.map(|a| a.workload_uid).unwrap_or_default(),
                profile: inline_profile(&sandbox.extensions)?,
            }))
        }
        ResourceKind::SecurityProfile => Ok(View::SecurityProfile(SecurityProfileView::compile(
            SecurityProfile::decode(value.value.as_slice())?,
        )?)),
    }
}

fn profile_references(values: &[Any]) -> Result<Option<Vec<PolicyResourceReference>>> {
    let mut result = None;
    for value in values
        .iter()
        .filter(|v| matches(v, "agentio.extensions.PolicyReference"))
    {
        let references = PolicyReference::decode(value.value.as_slice())?;
        if references.type_url != SECURITY_PROFILE {
            continue;
        }
        if result.is_some() {
            bail!("duplicate SecurityProfile binding");
        }
        for reference in &references.resources {
            if reference.name.is_empty() {
                bail!("empty SecurityProfile reference");
            }
        }
        result = Some(references.resources);
    }
    Ok(result)
}

fn inline_profile(values: &[Any]) -> Result<Option<SecurityProfileView>> {
    let mut result = None;
    for value in values.iter().filter(|v| v.type_url == SECURITY_PROFILE) {
        if result.is_some() {
            bail!("duplicate inline SecurityProfile");
        }
        result = Some(SecurityProfileView::compile(SecurityProfile::decode(
            value.value.as_slice(),
        )?)?);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::agentio::security::{ProxyAddress, SniPolicy, sni_rule::Proxy};

    #[test]
    fn sni_projection_preserves_action_order_and_ports() {
        let policy = SniPolicy {
            rules: vec![
                SniRule {
                    r#match: Some(SniMatch {
                        sni: vec!["skip.example.com".into()],
                        ports: vec![443, 8443],
                    }),
                    action: SniAction::Passthrough as i32,
                    proxy: Some(Proxy::ProxyAddress(ProxyAddress {
                        host: "proxy.example.com".into(),
                        port: 3128,
                        require_tls: true,
                    })),
                },
                SniRule {
                    r#match: Some(SniMatch {
                        sni: vec!["*".into()],
                        ports: vec![],
                    }),
                    action: SniAction::Deny as i32,
                    proxy: None,
                },
            ],
        };
        let profile = SecurityProfileView::compile(SecurityProfile {
            uid: r#"profile"with\escapes"#.into(),
            policy_json: b"not HTTP JSON".to_vec(),
            sni_policy: Some(policy),
            tcp_policy: Some(Default::default()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&profile.connection_json).unwrap(),
            serde_json::json!({
                "uid": r#"profile"with\escapes"#,
                "sniPolicy": {"rules": [
                    {"action": "SNI_ACTION_PASSTHROUGH",
                     "match": {"sni": ["skip.example.com"], "ports": [443, 8443]},
                     "proxyAddress": {"host": "proxy.example.com", "port": 3128, "requireTls": true}},
                    {"action": "SNI_ACTION_DENY", "match": {"sni": ["*"]}}
                ]},
                "tcpPolicy": {"rules": []}
            })
        );
    }
}
