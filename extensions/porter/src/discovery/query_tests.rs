// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::wire::agentio::{
    sandbox::{
        GetSandboxPolicyRequest, GetSandboxPolicyResponse, GetSandboxRequest, GetSandboxResponse,
        Sandbox, SandboxBinding,
        sandbox_query_service_server::{SandboxQueryService, SandboxQueryServiceServer},
    },
    security::SecurityProfile,
};
use prost::Message;
use std::sync::atomic::AtomicUsize;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{
    Code, Status,
    transport::{Channel, Endpoint, Server},
};

#[derive(Default)]
struct Service {
    bindings: Mutex<HashMap<String, GetSandboxResponse>>,
    policies: Mutex<HashMap<String, GetSandboxPolicyResponse>>,
    binding_error: Mutex<Option<Code>>,
    policy_error: Mutex<Option<Code>>,
    policy_delay: Mutex<Duration>,
    last_policy_request: Mutex<Option<GetSandboxPolicyRequest>>,
    binding_calls: AtomicUsize,
    policy_calls: AtomicUsize,
}

fn authorize<T>(req: &tonic::Request<T>) -> Result<(), Status> {
    if req
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        == Some("Bearer token")
    {
        Ok(())
    } else {
        Err(Status::unauthenticated("invalid identity"))
    }
}

#[tonic::async_trait]
impl SandboxQueryService for Arc<Service> {
    async fn get_sandbox(
        &self,
        req: tonic::Request<GetSandboxRequest>,
    ) -> Result<tonic::Response<GetSandboxResponse>, Status> {
        self.binding_calls.fetch_add(1, Ordering::Relaxed);
        authorize(&req)?;
        if let Some(code) = *self.binding_error.lock().unwrap() {
            return Err(Status::new(code, "binding failure"));
        }
        Ok(tonic::Response::new(
            self.bindings
                .lock()
                .unwrap()
                .get(&req.get_ref().name)
                .cloned()
                .unwrap_or_default(),
        ))
    }

    async fn get_sandbox_policy(
        &self,
        req: tonic::Request<GetSandboxPolicyRequest>,
    ) -> Result<tonic::Response<GetSandboxPolicyResponse>, Status> {
        authorize(&req)?;
        let req = req.into_inner();
        let response = self
            .policies
            .lock()
            .unwrap()
            .get(&req.instance_uid)
            .cloned();
        *self.last_policy_request.lock().unwrap() = Some(req);
        let delay = *self.policy_delay.lock().unwrap();
        self.policy_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(code) = *self.policy_error.lock().unwrap() {
            return Err(Status::new(code, "policy failure"));
        }
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(tonic::Response::new(response.ok_or_else(|| {
            Status::not_found("instance disappeared")
        })?))
    }
}

pub(super) struct QueryFixture {
    service: Arc<Service>,
    token_path: String,
    channel: Channel,
    ttl: Mutex<Duration>,
    _dir: tempfile::TempDir,
    server: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Drop for QueryFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl QueryFixture {
    pub(super) async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "token").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let service = Arc::new(Service::default());
        let server = tokio::spawn(
            Server::builder()
                .add_service(SandboxQueryServiceServer::new(service.clone()))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let channel = Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        Self {
            service,
            token_path: token.to_str().unwrap().into(),
            channel,
            ttl: Mutex::new(Duration::from_secs(60)),
            _dir: dir,
            server,
        }
    }

    pub(super) fn client(&self) -> Arc<Client> {
        let c = Client::with_sandbox_source(
            CacheConfig::default(),
            Metrics::new(),
            Some(SandboxSource::Rpc),
        );
        c.query
            .as_ref()
            .unwrap()
            .connected(self.channel.clone(), &self.token_path);
        c
    }

    pub(super) fn put(&self, name: &str, sandbox: Sandbox) {
        let instance = format!("instance-{}", sandbox.uid);
        let host = sandbox.attester.map(|a| a.workload_uid).unwrap_or_default();
        self.put_raw(
            name,
            binding(&sandbox.uid, &instance, &host, ""),
            Some(GetSandboxPolicyResponse {
                extensions: sandbox.extensions,
                cache_ttl: Some((*self.ttl.lock().unwrap()).try_into().unwrap()),
                ..Default::default()
            }),
        );
    }

    pub(super) fn put_raw(
        &self,
        name: &str,
        response: GetSandboxResponse,
        policy: Option<GetSandboxPolicyResponse>,
    ) {
        if let Some(policy) = policy {
            let instance = &response.binding.as_ref().unwrap().instance_uid;
            self.service
                .policies
                .lock()
                .unwrap()
                .insert(instance.clone(), policy);
        }
        self.service
            .bindings
            .lock()
            .unwrap()
            .insert(name.into(), response);
    }

    pub(super) fn clear(&self) {
        self.service.bindings.lock().unwrap().clear();
        self.service.policies.lock().unwrap().clear();
    }

    pub(super) fn binding_calls(&self) -> usize {
        self.service.binding_calls.load(Ordering::Relaxed)
    }
    pub(super) fn policy_calls(&self) -> usize {
        self.service.policy_calls.load(Ordering::Relaxed)
    }
    pub(super) fn set_ttl(&self, ttl: Duration) {
        *self.ttl.lock().unwrap() = ttl;
    }
    pub(super) fn set_policy_delay(&self, delay: Duration) {
        *self.service.policy_delay.lock().unwrap() = delay;
    }
    pub(super) fn set_policy_error(&self, code: Option<Code>) {
        *self.service.policy_error.lock().unwrap() = code;
    }

    async fn wait_for_policy_request(&self) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while self.policy_calls() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

fn binding(uid: &str, instance: &str, host: &str, revision: &str) -> GetSandboxResponse {
    GetSandboxResponse {
        binding: Some(SandboxBinding {
            uid: uid.into(),
            instance_uid: instance.into(),
            workload_uid: host.into(),
            policy_revision: revision.into(),
            ..Default::default()
        }),
    }
}

fn policy(uid: &str, revision: &str, ttl: Duration) -> GetSandboxPolicyResponse {
    GetSandboxPolicyResponse {
        extensions: vec![prost_types::Any {
            type_url: view::SECURITY_PROFILE.into(),
            value: SecurityProfile {
                uid: uid.into(),
                tcp_policy: Some(Default::default()),
                ..Default::default()
            }
            .encode_to_vec(),
        }],
        policy_revision: revision.into(),
        cache_ttl: Some(ttl.try_into().unwrap()),
    }
}

fn assert_view(value: &View, host: &str, policy: &str) {
    let View::Sandbox(s) = value else {
        panic!("expected Sandbox view")
    };
    assert_eq!(s.workload_uid, host);
    assert_eq!(s.profile.as_ref().unwrap().uid, policy);
}

#[tokio::test]
async fn name_and_alias_read_the_current_binding_and_share_only_instance_policy() {
    let f = QueryFixture::new().await;
    let c = f.client();
    let kind = ResourceKind::Sandbox;
    let initial = c.initial(&Node::default(), &mut Default::default());
    assert!(initial.iter().all(|r| r.type_url != kind.type_url()));
    let old = binding("uid", "first", "host-one", "r1");
    f.put_raw(
        "uid",
        old.clone(),
        Some(policy("old", "r1", Duration::from_secs(60))),
    );
    f.put_raw("ns/pod", old, None);
    assert_view(
        &c.demand(kind, "uid", None).await.unwrap(),
        "host-one",
        "old",
    );
    f.put_raw("ns/pod", binding("uid", "first", "host-two", "r1"), None);
    assert_view(
        &c.demand(kind, "ns/pod", None).await.unwrap(),
        "host-two",
        "old",
    );
    assert_eq!(f.policy_calls(), 1);
    f.clear();
    assert_eq!(
        c.demand(kind, "ns/pod", None).await.unwrap_err(),
        DemandError::NotFound
    );
    f.put_raw(
        "ns/pod",
        binding("uid", "replacement", "host-two", "r1"),
        Some(policy("new", "r1", Duration::from_secs(60))),
    );
    assert_view(
        &c.demand(kind, "ns/pod", None).await.unwrap(),
        "host-two",
        "new",
    );
    assert_eq!((f.binding_calls(), f.policy_calls()), (4, 2));
    assert!(c.outgoing(&mut Default::default()).is_empty());
    let metrics = c.metrics.encode().unwrap();
    for (outcome, count) in [("bound", 3), ("hit", 1), ("miss", 2), ("not_found", 1)] {
        assert!(metrics.lines().any(|line| line
            == format!("agentio_porter_sandbox_query_total{{result=\"{outcome}\"}} {count}")));
    }
}

#[tokio::test]
async fn binding_and_policy_failures_never_return_a_previous_value() {
    let f = QueryFixture::new().await;
    let c = f.client();
    let get = || c.demand(ResourceKind::Sandbox, "uid", None);
    f.put_raw(
        "uid",
        binding("uid", "instance", "host", "r1"),
        Some(policy("old", "r1", Duration::from_secs(60))),
    );
    assert_view(&get().await.unwrap(), "host", "old");
    *f.service.binding_error.lock().unwrap() = Some(Code::Unavailable);
    assert_eq!(
        get().await.unwrap_err(),
        DemandError::Query(Code::Unavailable)
    );
    *f.service.binding_error.lock().unwrap() = None;
    std::fs::write(&f.token_path, "rotated").unwrap();
    assert_eq!(
        get().await.unwrap_err(),
        DemandError::Query(Code::Unauthenticated)
    );
    std::fs::write(&f.token_path, "token").unwrap();
    assert_eq!(f.policy_calls(), 1);
    f.put_raw("uid", binding("uid", "instance", "host", "r2"), None);
    // This fixture can return the old revision even to a request for the new one.
    assert_eq!(
        get().await.unwrap_err(),
        DemandError::Query(Code::FailedPrecondition)
    );
    assert_eq!(
        f.service
            .last_policy_request
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .policy_revision,
        "r2"
    );
    for code in [Code::NotFound, Code::Unavailable, Code::FailedPrecondition] {
        f.set_policy_error(Some(code));
        assert_eq!(get().await.unwrap_err(), DemandError::Query(code));
    }
    f.set_policy_error(None);
    f.put_raw(
        "uid",
        binding("uid", "instance", "host", "r2"),
        Some(policy("new", "r2", Duration::from_secs(60))),
    );
    assert_view(&get().await.unwrap(), "host", "new");
}

#[tokio::test]
async fn unversioned_policy_expires_and_zero_ttl_never_persists() {
    let f = QueryFixture::new().await;
    let c = f.client();
    let get = || c.demand(ResourceKind::Sandbox, "uid", None);
    let b = binding("uid", "i", "host", "");
    f.put_raw(
        "uid",
        b.clone(),
        Some(policy("one", "server-1", Duration::from_millis(500))),
    );
    assert_view(&get().await.unwrap(), "host", "one");
    f.put_raw(
        "uid",
        b.clone(),
        Some(policy("two", "server-2", Duration::ZERO)),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_view(&get().await.unwrap(), "host", "one");
    tokio::time::sleep(Duration::from_millis(380)).await;
    f.set_policy_error(Some(Code::Unavailable));
    assert_eq!(
        get().await.unwrap_err(),
        DemandError::Query(Code::Unavailable)
    );
    f.set_policy_error(None);
    assert_view(&get().await.unwrap(), "host", "two");
    f.put_raw("uid", b, Some(policy("three", "server-3", Duration::ZERO)));
    assert_view(&get().await.unwrap(), "host", "three");
    assert_eq!((f.binding_calls(), f.policy_calls()), (5, 4));
}

#[tokio::test]
async fn concurrent_bindings_remain_independent_and_policy_fetch_survives_cancellation() {
    let f = QueryFixture::new().await;
    let c = f.client();
    let key = "ns/pod";
    f.put_raw(
        key,
        binding("uid", "i", "host", "r"),
        Some(policy("one", "r", Duration::from_secs(60))),
    );
    f.set_policy_delay(Duration::from_millis(150));
    let first = tokio::spawn({
        let c = c.clone();
        async move { c.demand(ResourceKind::Sandbox, key, None).await }
    });
    f.wait_for_policy_request().await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let many = try_join_all((0..16).map(|_| c.demand(ResourceKind::Sandbox, key, None)))
        .await
        .unwrap();
    for v in many {
        assert_view(&v, "host", "one");
    }
    assert_eq!((f.binding_calls(), f.policy_calls()), (17, 1));
}

#[tokio::test]
async fn older_inflight_revision_cannot_replace_a_newer_policy() {
    let f = QueryFixture::new().await;
    let c = f.client();
    f.set_policy_delay(Duration::from_millis(150));
    f.put_raw(
        "uid",
        binding("uid", "i", "host", "1"),
        Some(policy("old", "1", Duration::from_secs(60))),
    );
    let first = tokio::spawn({
        let c = c.clone();
        async move { c.demand(ResourceKind::Sandbox, "uid", None).await.unwrap() }
    });
    f.wait_for_policy_request().await;
    f.set_policy_delay(Duration::ZERO);
    f.put_raw(
        "uid",
        binding("uid", "i", "host", "2"),
        Some(policy("new", "2", Duration::from_secs(60))),
    );
    let get = || c.demand(ResourceKind::Sandbox, "uid", None);
    assert_view(&get().await.unwrap(), "host", "new");
    assert_view(&first.await.unwrap(), "host", "old");
    assert_view(&get().await.unwrap(), "host", "new");
    assert_eq!((f.binding_calls(), f.policy_calls()), (3, 2));
}
