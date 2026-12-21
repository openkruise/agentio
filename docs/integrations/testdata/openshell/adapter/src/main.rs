// SPDX-License-Identifier: Apache-2.0

//! Loopback HTTPCallout example for the Agentio integration guide.
//! The test harness supplies synthetic identities and fixed policy bindings.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::serve::ListenerExt;
use axum::{Json, Router, routing::post};
use openshell_policy_runtime_interface::L7PolicyContext;
use openshell_supervisor_network::l7::{L7Protocol, L7RequestInfo};
use openshell_supervisor_network::opa::OpaEngine;
use openshell_supervisor_network::policy_types::{
    EnforcementSetting, NetworkAction, NetworkInput, TlsSetting,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invocation {
    subject: Subject,
    request: Request,
    #[serde(rename = "source")]
    _source: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Subject {
    workload: Workload,
    sandbox: Sandbox,
}

#[derive(Deserialize)]
struct Workload {
    namespace: String,
}

#[derive(Deserialize)]
struct Sandbox {
    uid: String,
}

// The EPE rule requests no user-controlled headers or body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    scheme: String,
    authority: String,
    method: String,
    path: String,
}

struct Bindings {
    weekly: OpaEngine,
    blocked: OpaEngine,
}

impl Bindings {
    fn fixtures() -> miette::Result<Self> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let rego =
            root.join("../core/crates/openshell-supervisor-network/data/sandbox-policy.rego");
        let samples = root.join("fixtures");
        // Only these trusted, sandbox-wide fixtures can be loaded. AgentIO
        // cannot attest executable paths, so never relax a caller's policy.
        let load = |name: &str| {
            OpaEngine::from_files_for_endpoint_only_proxy(&rego, &samples.join(name), None)
        };
        Ok(Self {
            weekly: load("candidate.yaml")?,
            blocked: load("deny-all.yaml")?,
        })
    }

    fn allowed(&self, call: Invocation) -> miette::Result<bool> {
        let engine = match (
            call.subject.workload.namespace.as_str(),
            call.subject.sandbox.uid.as_str(),
        ) {
            ("demo", "kruise:weekly") => &self.weekly,
            ("demo", "kruise:blocked") => &self.blocked,
            _ => return Ok(false),
        };
        let req = call.request;
        // This experiment accepts only canonical HTTPS REST paths. It does
        // not implement the proxy's full URI normalization or query parsing.
        if req.scheme != "https"
            || !req.path.starts_with('/')
            || req.path.len() > 256
            || req.path.contains("//")
            || req.path.split('/').any(|s| matches!(s, "." | ".."))
            || !req
                .path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
            || !matches!(
                req.method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
            )
        {
            return Ok(false);
        }
        let host = req.authority.strip_suffix(":443").unwrap_or(&req.authority);
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        {
            return Ok(false);
        }
        let network = NetworkInput {
            host: host.to_owned(),
            port: 443,
            binary_path: PathBuf::new(),
            binary_sha256: String::new(),
            ancestors: vec![],
            cmdline_paths: vec![],
        };
        let auth = engine.authorize_egress(&network)?;
        let NetworkAction::Allow {
            matched_policy: Some(policy_name),
        } = auth.action
        else {
            return Ok(false);
        };
        let [endpoint] = auth.endpoint_configs.as_slice() else {
            return Ok(false);
        };
        if endpoint.protocol.l7() != Some(L7Protocol::Rest)
            || endpoint.enforcement != EnforcementSetting::Enforce
            || endpoint.tls != TlsSetting::Auto
        {
            return Ok(false);
        }
        let context = L7PolicyContext {
            host: network.host,
            port: network.port,
            policy_name,
            ..Default::default()
        };
        let request = L7RequestInfo {
            action: req.method,
            target: req.path,
            query_params: HashMap::new(),
            graphql: None,
            jsonrpc: None,
        };
        let evaluator = engine.clone_engine_for_tunnel(auth.generation)?;
        Ok(evaluator.evaluate_request(&context, &request)?.allowed)
    }
}

fn decision(bindings: &Bindings, body: &[u8]) -> Value {
    let allowed = serde_json::from_slice(body)
        .ok()
        .and_then(|invocation| bindings.allowed(invocation).ok())
        .unwrap_or(false);
    if allowed {
        json!({"action":"continue"})
    } else {
        json!({"action":"respond","reason":"openshell_denied","response":{"statusCode":403}})
    }
}

async fn callout(State(bindings): State<Arc<Bindings>>, body: Bytes) -> Json<Value> {
    Json(decision(&bindings, &body))
}

#[tokio::main]
async fn main() -> miette::Result<()> {
    use miette::IntoDiagnostic;
    let app = Router::new()
        .route("/callout", post(callout))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(Arc::new(Bindings::fixtures()?));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .into_diagnostic()?;
    println!(
        "http://{}/callout",
        listener.local_addr().into_diagnostic()?
    );
    let listener =
        listener.tap_io(|stream| openshell_core::net::set_tcp_nodelay_best_effort(stream));
    axum::serve(listener, app).await.into_diagnostic()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weekly() -> Value {
        json!({
            "subject": {
                "workload":{"namespace":"demo","labels":{"team":"team-a"}},
                "sandbox":{"uid":"kruise:weekly"}
            },
            "request": {
                "scheme":"https","method":"GET",
                "authority":"api.example.com","path":"/team-a/weekly"
            }
        })
    }

    fn assert_denied(bindings: &Bindings, call: &Value) {
        let reply = decision(bindings, call.to_string().as_bytes());
        assert_eq!(reply["action"], "respond");
        assert_eq!(reply["response"]["statusCode"], 403);
    }

    #[test]
    fn requires_an_exact_sandbox_binding() {
        let bindings = Bindings::fixtures().unwrap();
        let mut call = weekly();
        assert_eq!(
            decision(&bindings, call.to_string().as_bytes()),
            json!({"action":"continue"})
        );
        for uid in ["kruise:blocked", "unknown", ""] {
            call["subject"]["sandbox"]["uid"] = json!(uid);
            assert_denied(&bindings, &call);
        }
        call["subject"]["sandbox"] = Value::Null;
        assert_denied(&bindings, &call);
        call = weekly();
        call["subject"]["workload"]["namespace"] = json!("other");
        assert_denied(&bindings, &call);
    }

    #[test]
    fn requires_the_network_and_rest_grants() {
        let bindings = Bindings::fixtures().unwrap();
        for (field, value) in [
            ("authority", "other.example.com"),
            ("authority", "api.example.com:8443"),
            ("scheme", "http"),
            ("method", "POST"),
            ("path", "/team-a/monthly"),
            ("path", "/team-b/weekly"),
            ("path", "/team-a/weekly?x=1"),
            ("path", "/team-a/%77eekly"),
            ("path", "/team-a//weekly"),
            ("path", "/team-a/./weekly"),
        ] {
            let mut call = weekly();
            call["request"][field] = json!(value);
            assert_denied(&bindings, &call);
        }
    }

    #[test]
    fn malformed_or_unexpected_messages_do_not_continue() {
        let bindings = Bindings::fixtures().unwrap();
        assert_eq!(decision(&bindings, b"{")["action"], "respond");
        let mut call = weekly();
        call["response"] = json!({"statusCode":200});
        assert_denied(&bindings, &call);
        call = weekly();
        call["request"]["headers"] = json!({"x-team":["team-a"]});
        assert_denied(&bindings, &call);
        bindings.weekly.enter_fail_closed("fixture").unwrap();
        assert_denied(&bindings, &weekly());
    }
}
