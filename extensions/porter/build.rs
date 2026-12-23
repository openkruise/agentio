// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = [
        "proto/discovery.proto",
        "proto/ext_proc.proto",
        "../../api/workload/v1/workload.proto",
        "../../api/sandbox/v1/sandbox.proto",
        "../../api/security/v1/trafficpolicy.proto",
        "../../api/extensions/v1/extensions.proto",
        "../../api/security/v1/snipolicy.proto",
        "../../api/security/v1/tcppolicy.proto",
        "../../api/security/v1/securityprofile.proto",
    ];
    tonic_prost_build::configure()
        .message_attribute(".agentio.security.TCPMatch", "#[derive(serde::Serialize)]")
        .message_attribute(
            ".agentio.security.ProxyAddress",
            r#"#[derive(serde::Serialize)] #[serde(rename_all = "camelCase")]"#,
        )
        .message_attribute(".agentio.security.SniMatch", "#[derive(serde::Serialize)]")
        .field_attribute(
            ".agentio.security.SniMatch.sni",
            r#"#[serde(skip_serializing_if = "Vec::is_empty")]"#,
        )
        .field_attribute(
            ".agentio.security.SniMatch.ports",
            r#"#[serde(skip_serializing_if = "Vec::is_empty")]"#,
        )
        .compile_protos(&files, &["proto", "../.."])?;
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed=../../api");
    Ok(())
}
