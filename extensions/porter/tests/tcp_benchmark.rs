// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

//! Opt-in local TCP benchmark using real TLS ADS and ext_proc gRPC.
//! The inventory server substitutes for Agentiod compilation.

use agentio_porter::wire::agentio::security::{
    SniAction, SniMatch, SniPolicy, SniRule, TcpAction, TcpMatch, TcpPolicy, TcpRule,
};
use agentio_porter::{
    discovery::{CacheConfig, Client, TransportConfig},
    metrics::Metrics,
    processor::{Gateway, Processor},
    wire::{
        ads,
        agentio::extensions::{PolicyReference, PolicyResourceReference, WorkloadMetadata},
        extproc,
        istio::workload::{Extension, Workload},
    },
};
use futures_util::Stream;
use prost::Message;
use prost_types::{Any, Struct, Value, value::Kind};
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use std::{
    collections::{BTreeMap, HashMap},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tonic::{
    Request, Response, Status, Streaming,
    transport::{Identity, Server, ServerTlsConfig, server::TcpIncoming},
};

const WDS: &str = "type.googleapis.com/istio.workload.Workload";
const SNI: &str = "type.googleapis.com/agentio.security.SNIPolicy";
const TCP: &str = "type.googleapis.com/agentio.extensions.TCPPolicy";

// Match the allocator used by the Linux Porter binary.
#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn pack(type_url: &str, value: impl Message) -> Any {
    Any {
        type_url: type_url.into(),
        value: value.encode_to_vec(),
    }
}

#[derive(Clone)]
struct Ads(Arc<HashMap<String, Any>>);

#[tonic::async_trait]
impl ads::aggregated_discovery_service_server::AggregatedDiscoveryService for Ads {
    type DeltaAggregatedResourcesStream =
        Pin<Box<dyn Stream<Item = Result<ads::DeltaDiscoveryResponse, Status>> + Send>>;
    async fn delta_aggregated_resources(
        &self,
        request: Request<Streaming<ads::DeltaDiscoveryRequest>>,
    ) -> Result<Response<Self::DeltaAggregatedResourcesStream>, Status> {
        assert_eq!(
            request.metadata().get("authorization").unwrap(),
            "Bearer benchmark"
        );
        let mut input = request.into_inner();
        let inventory = self.0.clone();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            let mut nonce = 0;
            while let Some(request) = input.message().await? {
                assert!(request.error_detail.is_none(), "benchmark received NACK: {:?}", request.error_detail);
                if request.resource_names_subscribe.is_empty() && request.resource_names_unsubscribe.is_empty() { continue; }
                nonce += 1;
                let mut reply = ads::DeltaDiscoveryResponse { type_url: request.type_url.clone(), nonce: nonce.to_string(), ..Default::default() };
                for name in request.resource_names_subscribe.into_iter().filter(|name| name != "*") {
                    match inventory.get(&name).filter(|body| body.type_url == request.type_url) {
                        Some(body) => reply.resources.push(ads::Resource { name, version: "1".into(), resource: Some(body.clone()), ..Default::default() }),
                        None => reply.removed_resources.push(name),
                    }
                }
                yield reply;
            }
        })))
    }
}

fn inventory(
    policies: usize,
    rules: usize,
    count: usize,
) -> (HashMap<String, Any>, Vec<extproc::ProcessingRequest>) {
    let mut resources = HashMap::new();
    let mut requests = Vec::new();
    let key = KeyPair::generate().unwrap();
    for i in 0..count {
        let uid = format!("source-{i}");
        let mut certificate = CertificateParams::default();
        certificate
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57874, 5, 1],
                format!(r#"{{"registry":"bench","uid":"{uid}"}}"#).into_bytes(),
            ));
        let certificate = certificate.self_signed(&key).unwrap().pem();
        let mut tcp = TcpPolicy { rules: Vec::new() };
        for j in 0..policies {
            for k in 0..rules {
                let last = j == policies - 1 && k == rules - 1;
                tcp.rules.push(TcpRule {
                    name: format!("profile-{j}-rule-{k}"),
                    action: if last {
                        TcpAction::Allow
                    } else {
                        TcpAction::Deny
                    } as i32,
                    r#match: vec![TcpMatch {
                        cidrs: vec![if last {
                            "192.0.2.1/32".into()
                        } else {
                            format!("198.51.100.{}/32", k % 256)
                        }],
                        ports: vec![443],
                    }],
                });
            }
        }
        let extensions = vec![
            Extension {
                name: "tcp".into(),
                config: Some(pack(TCP, tcp)),
            },
            Extension {
                name: "metadata".into(),
                config: Some(pack(
                    "type.googleapis.com/agentio.extensions.WorkloadMetadata",
                    WorkloadMetadata {
                        labels: (0..20)
                            .map(|j| (format!("label-{j}"), format!("value-{j}")))
                            .collect(),
                        ..Default::default()
                    },
                )),
            },
            Extension {
                name: "sni".into(),
                config: Some(pack(
                    SNI,
                    SniPolicy {
                        rules: (0..8)
                            .map(|j| SniRule {
                                proxy: None,
                                r#match: Some(SniMatch {
                                    sni: vec![format!("host-{j}.example.com")],
                                    ..Default::default()
                                }),
                                action: SniAction::TlsTermination as i32,
                            })
                            .collect(),
                    },
                )),
            },
        ];
        let mut retained = Vec::new();
        let mut tcp = TcpPolicy::default();
        let mut sni = SniPolicy::default();
        for extension in extensions {
            let value = extension.config.as_ref().unwrap();
            if value.type_url == TCP {
                tcp = TcpPolicy::decode(value.value.as_slice()).unwrap();
            } else if value.type_url == SNI {
                sni = SniPolicy::decode(value.value.as_slice()).unwrap();
            } else {
                retained.push(extension);
            }
        }
        let shared = std::env::var("PORTER_BENCH_SHARED").as_deref() == Ok("1");
        let mut references = Vec::new();
        for j in 0..policies {
            let name = if shared {
                format!("profiles/shared/{j}")
            } else {
                format!("profiles/{uid}/{j}")
            };
            let profile = agentio_porter::wire::agentio::security::SecurityProfile {
                name: name.clone(),
                uid: name.clone(),
                tcp_policy: Some(TcpPolicy {
                    rules: tcp.rules[j * rules..(j + 1) * rules].to_vec(),
                }),
                sni_policy: (j == 0).then(|| sni.clone()),
                ..Default::default()
            };
            references.push(PolicyResourceReference {
                name: name.clone(),
                uid: name.clone(),
                extensions: vec![],
            });
            resources
                .entry(name)
                .or_insert_with(|| pack(agentio_porter::view::SECURITY_PROFILE, profile));
        }
        retained.push(Extension {
            name: "security-profile-reference".into(),
            config: Some(pack(
                "type.googleapis.com/agentio.extensions.PolicyReference",
                PolicyReference {
                    type_url: agentio_porter::view::SECURITY_PROFILE.into(),
                    resources: references,
                },
            )),
        });
        let extensions = retained;
        resources.insert(
            format!("workload/bench/{uid}"),
            pack(
                WDS,
                Workload {
                    uid: uid.clone(),
                    name: uid,
                    namespace: "bench".into(),
                    extensions,
                    ..Default::default()
                },
            ),
        );
        requests.push(extproc::ProcessingRequest {
            request_headers: Some(extproc::HttpHeaders {
                headers: Some(extproc::HeaderMap {
                    headers: vec![
                        extproc::HeaderValue {
                            key: ":method".into(),
                            value: "CONNECT".into(),
                            ..Default::default()
                        },
                        extproc::HeaderValue {
                            key: ":authority".into(),
                            value: "192.0.2.1:443".into(),
                            ..Default::default()
                        },
                    ],
                }),
                ..Default::default()
            }),
            attributes: HashMap::from([(
                "envoy.filters.http.ext_proc".into(),
                Struct {
                    fields: BTreeMap::from([(
                        "filter_state['agentio.peer.certificate']".into(),
                        Value {
                            kind: Some(Kind::StringValue(certificate)),
                        },
                    )]),
                },
            )]),
        });
    }
    (resources, requests)
}

fn allowed(
    response: extproc::ProcessingResponse,
    profile_count: Option<usize>,
    verify_count: bool,
) {
    assert!(matches!(
        response.response,
        Some(extproc::processing_response::Response::RequestHeaders(_))
    ));
    let metadata = response.dynamic_metadata.unwrap();
    let Some(Kind::StructValue(agentio)) = &metadata.fields["agentio"].kind else {
        panic!("missing agentio metadata")
    };
    assert!(!agentio.fields.contains_key("tcp") && !agentio.fields.contains_key("sni"));
    assert!(agentio.fields.contains_key("workload"));
    let Some(profile_count) = profile_count else {
        assert!(!agentio.fields.contains_key("connection"));
        return;
    };
    let Some(Kind::StructValue(connection)) = &agentio.fields["connection"].kind else {
        panic!("missing connection policy")
    };
    let Some(Kind::StringValue(policy)) = &connection.fields["policy"].kind else {
        panic!("missing policy")
    };
    // Validate the projected profiles during warmup, outside the timed path.
    if verify_count {
        let policy: serde_json::Value = serde_json::from_str(policy).unwrap();
        assert_eq!(policy["profiles"].as_array().unwrap().len(), profile_count);
    }
}

fn report(case: &str, mode: &str, mut samples: Vec<f64>, elapsed: Duration) {
    samples.sort_by(f64::total_cmp);
    println!(
        "{}",
        serde_json::json!({"case":case, "mode":mode, "requests":samples.len(),
        "mean_us":samples.iter().sum::<f64>()/samples.len() as f64,
        "p50_us":samples[samples.len()/2], "p99_us":samples[(samples.len()*99/100).min(samples.len()-1)],
        "rps":samples.len() as f64/elapsed.as_secs_f64()})
    );
}

// One protectedBackends policy is shared by all CONNECT requests. Measure just
// the conversion into ext_proc metadata, after the xDS update has been applied.
#[test]
#[ignore = "performance benchmark; run release build in isolation with --nocapture"]
fn project_system_tcp_policy_benchmark() {
    for count in [10, 1_000, 10_000] {
        let policy = agentio_porter::tcp::Policy::compile(TcpPolicy {
            rules: vec![TcpRule {
                name: "deny-system-services".into(),
                action: TcpAction::Deny as i32,
                r#match: vec![TcpMatch {
                    cidrs: (0..count)
                        .map(|i| format!("10.2.{}.{}/32", i / 256, i % 256))
                        .collect(),
                    ports: vec![],
                }],
            }],
        })
        .unwrap();
        let mut samples = Vec::with_capacity(500);
        let start = Instant::now();
        for _ in 0..500 {
            let now = Instant::now();
            std::hint::black_box(serde_json::to_string(&policy).unwrap());
            samples.push(now.elapsed().as_secs_f64() * 1e6);
        }
        report(
            &format!("{count} CIDRs"),
            "project",
            samples,
            start.elapsed(),
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance benchmark; run release build in isolation with --nocapture"]
async fn connect_tcp_policy_benchmark() {
    run_cases(
        Gateway::AgentioEgress,
        true,
        &[(0, 0), (1, 16), (8, 16), (8, 128), (32, 32)],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance benchmark; run release build in isolation with --nocapture"]
async fn workload_delta_benchmark() {
    run_cases(Gateway::Agentgateway, false, &[(0, 0)]).await;
    run_cases(
        Gateway::AgentioEgress,
        false,
        &[(0, 0), (1, 16), (8, 16), (8, 128), (32, 32)],
    )
    .await;
}

async fn run_cases(gateway: Gateway, sandbox_mode: bool, cases: &[(usize, usize)]) {
    let samples: usize = std::env::var("PORTER_BENCH_REQUESTS")
        .unwrap_or_else(|_| "5000".into())
        .parse()
        .unwrap();
    assert!(samples >= 100);
    for &(policies, rules) in cases {
        let case = match gateway {
            Gateway::Agentgateway => "identity".to_owned(),
            Gateway::AgentioEgress => format!("{policies}x{rules}"),
        };
        // The original alias benchmark includes an SNI-only profile in its zero-TCP case.
        let profiles = if sandbox_mode {
            policies.max(1)
        } else {
            policies
        };
        let profile_count = (gateway == Gateway::AgentioEgress).then_some(profiles);
        let (resources, requests) = inventory(profiles, rules, 101);
        let stop = CancellationToken::new();
        let directory = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let roots = directory.path().join("root.pem");
        let token = directory.path().join("token");
        std::fs::write(&roots, cert.cert.pem()).unwrap();
        std::fs::write(&token, "benchmark").unwrap();
        let ads_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ads_port = ads_listener.local_addr().unwrap().port();
        let ads_server = tokio::spawn(
            Server::builder()
                .tls_config(ServerTlsConfig::new().identity(Identity::from_pem(
                    cert.cert.pem(),
                    cert.signing_key.serialize_pem(),
                )))
                .unwrap()
                .add_service(
                    ads::aggregated_discovery_service_server::AggregatedDiscoveryServiceServer::new(
                        Ads(Arc::new(resources)),
                    ),
                )
                .serve_with_incoming_shutdown(
                    // Supplied streams bypass tonic's TCP_NODELAY setting; match production.
                    TcpIncoming::from(ads_listener).with_nodelay(Some(true)),
                    stop.clone().cancelled_owned(),
                ),
        );
        let client = Client::new(
            CacheConfig {
                max_entries: 10000,
                idle_ttl: Duration::from_secs(600),
            },
            Metrics::new(),
            sandbox_mode,
        );
        let discovery = tokio::spawn(client.clone().run(
            TransportConfig {
                address: format!("localhost:{ads_port}"),
                root_path: roots.to_string_lossy().into(),
                token_path: token.to_string_lossy().into(),
                node: ads::Node {
                    id: "agentio-porter~benchmark".into(),
                    ..Default::default()
                },
            },
            stop.clone(),
        ));
        let mut ready = client.readiness();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !*ready.borrow_and_update() {
                ready.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        let processor = Processor {
            authenticator: Arc::new(agentio_porter::identity::Native),
            gateway,
            client,
            cluster_id: "Kubernetes".into(),
            timeout: Duration::from_secs(4),
        };

        // Distinct profiles miss with each Workload; shared profiles warm after the first sample.
        let begin = Instant::now();
        let mut durations = Vec::new();
        for request in &requests[1..] {
            let start = Instant::now();
            allowed(
                processor.handle(request.clone()).await.unwrap(),
                profile_count,
                false,
            );
            durations.push(start.elapsed().as_secs_f64() * 1e6);
        }
        report(&case, "cold_handler_tls_ads", durations, begin.elapsed());
        for warmup in 0..1000 {
            allowed(
                processor.handle(requests[0].clone()).await.unwrap(),
                profile_count,
                warmup == 0,
            );
        }
        let begin = Instant::now();
        let mut durations = Vec::with_capacity(samples);
        for _ in 0..samples {
            let start = Instant::now();
            allowed(
                processor.handle(requests[0].clone()).await.unwrap(),
                profile_count,
                false,
            );
            durations.push(start.elapsed().as_secs_f64() * 1e6);
        }
        report(&case, "hot_handler", durations, begin.elapsed());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(
            Server::builder()
                .add_service(
                    extproc::external_processor_server::ExternalProcessorServer::new(processor),
                )
                .serve_with_incoming_shutdown(
                    TcpIncoming::from(listener).with_nodelay(Some(true)),
                    stop.clone().cancelled_owned(),
                ),
        );
        let rpc = extproc::external_processor_client::ExternalProcessorClient::connect(format!(
            "http://127.0.0.1:{port}"
        ))
        .await
        .unwrap();
        for concurrency in [1, 16] {
            let begin = Instant::now();
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..concurrency {
                let mut rpc = rpc.clone();
                let request = requests[0].clone();
                tasks.spawn(async move {
                    let mut durations = Vec::new();
                    for _ in 0..samples / concurrency {
                        let start = Instant::now();
                        let mut stream = rpc
                            .process(tokio_stream::iter([request.clone()]))
                            .await
                            .unwrap()
                            .into_inner();
                        allowed(
                            stream.message().await.unwrap().unwrap(),
                            profile_count,
                            false,
                        );
                        assert!(stream.message().await.unwrap().is_none());
                        durations.push(start.elapsed().as_secs_f64() * 1e6);
                    }
                    durations
                });
            }
            let mut durations = Vec::new();
            while let Some(result) = tasks.join_next().await {
                durations.extend(result.unwrap());
            }
            report(
                &case,
                &format!("hot_grpc_c{concurrency}"),
                durations,
                begin.elapsed(),
            );
        }
        drop(rpc);
        stop.cancel();
        discovery.await.unwrap();
        server.await.unwrap().unwrap();
        ads_server.await.unwrap().unwrap();
    }
}
