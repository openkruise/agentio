// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0
use crate::proxy::*;

#[test]
fn tls_identity_sends_sni_only_for_dns_names() {
    for (url, sni, san) in [
        ("https://proxy.test:443", "proxy.test", "proxy.test"),
        ("https://192.0.2.1:443", "", "192.0.2.1"),
        ("https://[2001:0db8::1]:443", "", "2001:db8::1"),
        ("https://[::ffff:c000:201]:443", "", "::ffff:192.0.2.1"),
    ] {
        let ep = endpoint(url).unwrap();
        assert_eq!(ep.host, san);
        let mut writes = Vec::new();
        assert!(set_tls_identity(&ep.host, |key, value| {
            writes.push((key.to_vec(), value.to_vec()));
            true
        }));
        assert_eq!(
            writes,
            [
                (b"envoy.network.upstream_server_name".to_vec(), sni.into()),
                (
                    b"envoy.network.upstream_subject_alt_names".to_vec(),
                    san.into()
                ),
            ]
        );
    }
}

#[test]
fn final_decision_is_bound_to_request_and_actual_socket() {
    let binding = Binding {
        workload_uid: "workload".into(),
        scheme: "https".into(),
        authority: "origin.test:9443".into(),
        method: "POST".into(),
        path: "/tools?x=1".into(),
    };
    let decision = serde_json::json!({"protocol":1,"binding":binding,"proxyURL":"https://proxy.test:8443","proxyAddress":"192.0.2.9:8443"});
    assert!(verify(&serde_json::to_vec(&decision).unwrap(), &binding).is_ok());
    for (pointer, changed) in [
        ("/protocol", serde_json::json!(2)),
        ("/proxyAddress", serde_json::json!("192.0.2.9:443")),
        ("/binding/workloadUID", serde_json::json!("attacker")),
        ("/binding/authority", serde_json::json!("other.test:9443")),
        ("/binding/path", serde_json::json!("/other")),
        ("/binding/scheme", serde_json::json!("http")),
        ("/binding/method", serde_json::json!("GET")),
    ] {
        let mut bad = decision.clone();
        *bad.pointer_mut(pointer).unwrap() = changed;
        assert!(
            verify(&serde_json::to_vec(&bad).unwrap(), &binding).is_err(),
            "{pointer}"
        );
    }
    for key in ["protocol", "proxyAddress", "binding", "proxyURL"] {
        let mut bad = decision.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(
            verify(&serde_json::to_vec(&bad).unwrap(), &binding).is_err(),
            "missing {key}"
        );
    }
}

#[test]
fn numeric_proxy_identity_must_match_approved_ip() {
    let binding = Binding {
        workload_uid: "w".into(),
        scheme: "http".into(),
        authority: "origin.test:80".into(),
        method: "GET".into(),
        path: "/".into(),
    };
    for endpoint in ["http://192.0.2.1:80", "https://[::ffff:192.0.2.1]:80"] {
        let mut decision = serde_json::json!({"protocol":1,"binding":binding,"proxyURL":endpoint,"proxyAddress":"192.0.2.1:80"});
        assert!(verify(&serde_json::to_vec(&decision).unwrap(), &binding).is_ok());
        decision["proxyAddress"] = "192.0.2.2:80".into();
        assert!(verify(&serde_json::to_vec(&decision).unwrap(), &binding).is_err());
    }
}
