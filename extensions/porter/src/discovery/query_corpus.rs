// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

//! Cross-language wire corpus: responses marshaled by the real Go compiler
//! (tests/query_fixtures.go) must decode and resolve identically here.

use super::query_tests::QueryFixture;
use super::*;
use crate::wire::agentio::sandbox::{GetSandboxPolicyResponse, GetSandboxResponse};
use base64::Engine as _;
use prost::Message;
use serde::Deserialize;
use tonic::Code;

#[derive(Deserialize)]
struct Expect {
    outcome: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    uid: String,
    #[serde(default)]
    instance_uid: String,
    #[serde(default)]
    profile: bool,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    binding: String,
    policy: Option<String>,
    expect: Expect,
}

#[tokio::test]
async fn wire_corpus_matches_go_compiler_outcomes() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/query_fixtures.json");
    let cases: Vec<Case> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(!cases.is_empty());
    let f = QueryFixture::new().await;
    for case in &cases {
        // Each case describes an independent cache, including those reusing an instance UID.
        let c = f.client();
        let binding: GetSandboxResponse = decode(&case.binding);
        if !case.expect.instance_uid.is_empty() {
            assert_eq!(
                binding.binding.as_ref().unwrap().instance_uid,
                case.expect.instance_uid,
                "{}: instance UID",
                case.name
            );
        }
        let policy = case
            .policy
            .as_deref()
            .map(decode::<GetSandboxPolicyResponse>);
        f.put_raw(&case.name, binding, policy);
        let result = c.demand(ResourceKind::Sandbox, &case.name, None).await;
        match case.expect.outcome.as_str() {
            "value" => {
                let value = result.unwrap();
                let View::Sandbox(s) = value.as_ref() else {
                    panic!("{}: expected Sandbox view", case.name);
                };
                assert_eq!(s.uid, case.expect.uid, "{}: uid", case.name);
                assert_eq!(
                    s.profile.is_some(),
                    case.expect.profile,
                    "{}: profile",
                    case.name
                );
            }
            "not_found" => assert!(
                matches!(result.unwrap_err(), DemandError::NotFound),
                "{}: expected NotFound",
                case.name
            ),
            "error" => {
                let expected = match case.expect.code.as_str() {
                    "DataLoss" => Code::DataLoss,
                    "FailedPrecondition" => Code::FailedPrecondition,
                    other => panic!("{}: unmapped code {other}", case.name),
                };
                assert!(
                    matches!(result.unwrap_err(), DemandError::Query(code) if code == expected),
                    "{}: expected {expected:?}",
                    case.name
                );
            }
            other => panic!("{}: unknown outcome {other}", case.name),
        }
    }
}

fn decode<T: Message + Default>(encoded: &str) -> T {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    T::decode(bytes.as_slice()).unwrap()
}
