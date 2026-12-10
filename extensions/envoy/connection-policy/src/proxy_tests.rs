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
fn final_decision_requires_a_matching_proxy_endpoint() {
    let decision = serde_json::json!({
        "proxyURL": "https://proxy.test:8443",
        "proxyAddress": "192.0.2.9:8443"
    });
    assert!(verify(&serde_json::to_vec(&decision).unwrap()).is_ok());
    let mut wrong_port = decision.clone();
    wrong_port["proxyAddress"] = "192.0.2.9:443".into();
    assert!(verify(&serde_json::to_vec(&wrong_port).unwrap()).is_err());
    for key in ["proxyAddress", "proxyURL"] {
        let mut incomplete = decision.clone();
        incomplete.as_object_mut().unwrap().remove(key);
        assert!(
            verify(&serde_json::to_vec(&incomplete).unwrap()).is_err(),
            "missing {key}"
        );
    }
}

#[test]
fn numeric_proxy_identity_must_match_approved_ip() {
    for endpoint in ["http://192.0.2.1:80", "https://[::ffff:192.0.2.1]:80"] {
        let mut decision = serde_json::json!({
            "proxyURL": endpoint,
            "proxyAddress": "192.0.2.1:80"
        });
        assert!(verify(&serde_json::to_vec(&decision).unwrap()).is_ok());
        decision["proxyAddress"] = "192.0.2.2:80".into();
        assert!(verify(&serde_json::to_vec(&decision).unwrap()).is_err());
    }
}
