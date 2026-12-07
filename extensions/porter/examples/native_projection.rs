// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0
//! Integration seam: decode compiler-produced protobuf through the production
//! Porter view and emit exactly its connection-policy projection.
use agentio_porter::view::{self, ResourceKind, View};
use prost_types::{Any, Value, value::Kind};

fn json(value: Value) -> serde_json::Value {
    match value.kind {
        None | Some(Kind::NullValue(_)) => serde_json::Value::Null,
        Some(Kind::BoolValue(v)) => v.into(),
        Some(Kind::NumberValue(v)) if v >= 0.0 && v.fract() == 0.0 => serde_json::json!(v as u64),
        Some(Kind::NumberValue(v)) => serde_json::json!(v),
        Some(Kind::StringValue(v)) => v.into(),
        Some(Kind::ListValue(v)) => v.values.into_iter().map(json).collect(),
        Some(Kind::StructValue(v)) => {
            serde_json::Value::Object(v.fields.into_iter().map(|(k, v)| (k, json(v))).collect())
        }
    }
}
fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|s| s == "--serve") {
        return tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?
            .block_on(serve(&args));
    }
    let path = std::env::args()
        .nth(1)
        .expect("SecurityProfile protobuf path");
    let View::SecurityProfile(profile) = view::decode(
        ResourceKind::SecurityProfile,
        &Any {
            type_url: ResourceKind::SecurityProfile.type_url().into(),
            value: std::fs::read(path)?,
        },
    )?
    else {
        unreachable!()
    };
    println!(
        "{}",
        serde_json::json!({"profiles":[json(profile.project_connection(true))]})
    );
    Ok(())
}

// Live mode runs production ADS transport, dependency resolution, native
// identity verification, and the actual Porter gRPC processor.
async fn serve(args: &[String]) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("agentio_porter=debug")
        .with_writer(std::io::stderr)
        .init();
    use agentio_porter::{
        discovery::{CacheConfig, Client, TransportConfig},
        metrics::Metrics,
        processor::{Gateway, Processor},
        wire::{ads::Node, extproc::external_processor_server::ExternalProcessorServer},
    };
    use std::{sync::Arc, time::Duration};
    let client = Client::new(CacheConfig::default(), Metrics::new(), false);
    let processor = Processor {
        client: client.clone(),
        authenticator: Arc::new(agentio_porter::identity::Native),
        cluster_id: "Kubernetes".into(),
        timeout: Duration::from_secs(3),
        enable_sni_traffic_policy: true,
        gateway: Gateway::AgentioEgress,
    };
    let stop = tokio_util::sync::CancellationToken::new();
    tokio::spawn(client.run(
        TransportConfig {
            address: args[3].clone(),
            root_path: args[4].clone(),
            token_path: args[5].clone(),
            node: Node {
                id: "porter-native-projection".into(),
                ..Default::default()
            },
        },
        stop,
    ));
    let listener = tokio::net::TcpListener::bind(&args[2]).await?;
    std::fs::write(&args[6], listener.local_addr()?.to_string())?;
    tonic::transport::Server::builder()
        .add_service(ExternalProcessorServer::new(processor))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
        .await?;
    Ok(())
}
