// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0
//! Runs Porter's production connection policy projection for integration tests.

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?
        .block_on(serve(&args))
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
        gateway: Gateway::AgentioEgress,
    };
    let stop = tokio_util::sync::CancellationToken::new();
    tokio::spawn(client.run(
        TransportConfig {
            address: args[1].clone(),
            root_path: args[2].clone(),
            token_path: args[3].clone(),
            node: Node {
                id: "porter-native-projection".into(),
                ..Default::default()
            },
        },
        stop,
    ));
    let listener = tokio::net::TcpListener::bind(&args[0]).await?;
    std::fs::write(&args[4], listener.local_addr()?.to_string())?;
    tonic::transport::Server::builder()
        .add_service(ExternalProcessorServer::new(processor))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
        .await?;
    Ok(())
}
