// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use moka::{Expiry, future::Cache};
use tonic::{Code, Request, transport::Channel};

use super::{DemandError, transport::read_bearer};
use crate::{
    metrics::{Metrics, SandboxResult},
    view::{self, SandboxView, SecurityProfileView, View},
    wire::agentio::sandbox::{
        GetSandboxPolicyRequest, GetSandboxRequest, SandboxBinding,
        sandbox_query_service_client::SandboxQueryServiceClient,
    },
};

#[derive(Clone, Hash, PartialEq, Eq)]
struct PolicyKey {
    instance_uid: String,
    revision: String,
}

#[derive(Clone)]
struct CachedPolicy {
    profile: Option<Arc<SecurityProfileView>>,
    ttl: Duration,
}

struct PolicyExpiry;
impl Expiry<PolicyKey, CachedPolicy> for PolicyExpiry {
    fn expire_after_create(
        &self,
        _: &PolicyKey,
        value: &CachedPolicy,
        _: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

pub(crate) struct SandboxQuery {
    connection: Mutex<Option<(Channel, Arc<str>)>>,
    policies: Cache<PolicyKey, CachedPolicy>,
    metrics: Arc<Metrics>,
}

impl SandboxQuery {
    pub(super) fn new(max_entries: usize, metrics: Arc<Metrics>) -> Self {
        let mut builder = Cache::builder().expire_after(PolicyExpiry);
        if max_entries != 0 {
            builder = builder.max_capacity(max_entries as u64);
        }
        Self {
            connection: Mutex::new(None),
            policies: builder.build(),
            metrics,
        }
    }

    pub(super) fn connected(&self, channel: Channel, token_path: &str) {
        *self.connection.lock().unwrap() = Some((channel, Arc::from(token_path)));
    }

    fn record(&self, result: &'static str) {
        self.metrics
            .sandbox_queries
            .get_or_create(&SandboxResult { result })
            .inc();
    }

    pub(super) async fn binding(&self, name: &str) -> Result<SandboxBinding, DemandError> {
        // A name or alias may already refer to a replacement instance on the next CONNECT.
        let result = async {
            let (mut client, req) = self.rpc(GetSandboxRequest { name: name.into() }).await?;
            let binding = client
                .get_sandbox(req)
                .await
                .map_err(|s| DemandError::Query(s.code()))?
                .into_inner()
                .binding
                .ok_or(DemandError::NotFound)?;
            if binding.uid.is_empty() || binding.instance_uid.is_empty() {
                return Err(DemandError::Query(Code::DataLoss));
            }
            Ok(binding)
        }
        .await;
        match &result {
            Ok(_) => self.record("bound"),
            Err(DemandError::NotFound) => self.record("not_found"),
            Err(error) => {
                tracing::warn!(%error, sandbox = name, "Sandbox binding query failed");
                self.record("error");
            }
        }
        result
    }

    pub(super) async fn with_policy(
        self: &Arc<Self>,
        binding: SandboxBinding,
    ) -> Result<Arc<View>, DemandError> {
        let key = PolicyKey {
            instance_uid: binding.instance_uid,
            revision: binding.policy_revision,
        };
        let policy = if let Some(policy) = self.policies.get(&key).await {
            self.record("hit");
            policy
        } else {
            let query = self.clone();
            // Keep the coalesced policy fetch alive if its initiating CONNECT times out.
            let policy = tokio::spawn(async move {
                query
                    .policies
                    .try_get_with_by_ref(&key, query.fetch_policy(&key))
                    .await
            })
            .await
            .expect("Sandbox policy fetch task failed")
            .map_err(|error| *error);
            self.record(if policy.is_ok() { "miss" } else { "error" });
            policy?
        };
        Ok(Arc::new(View::Sandbox(SandboxView {
            uid: binding.uid,
            workload_uid: binding.workload_uid,
            profile: policy.profile,
        })))
    }

    async fn fetch_policy(&self, key: &PolicyKey) -> Result<CachedPolicy, DemandError> {
        let (mut client, req) = self
            .rpc(GetSandboxPolicyRequest {
                instance_uid: key.instance_uid.clone(),
                policy_revision: key.revision.clone(),
            })
            .await?;
        let reply = client
            .get_sandbox_policy(req)
            .await
            .map_err(|s| DemandError::Query(s.code()))?
            .into_inner();
        if !key.revision.is_empty() && reply.policy_revision != key.revision {
            return Err(DemandError::Query(Code::FailedPrecondition));
        }
        let ttl: Duration = reply
            .cache_ttl
            .filter(|t| {
                (0..=315_576_000_000).contains(&t.seconds) && (0..1_000_000_000).contains(&t.nanos)
            })
            .ok_or(DemandError::Query(Code::DataLoss))?
            .try_into()
            .map_err(|_| DemandError::Query(Code::DataLoss))?;
        let profile = view::inline_profile(&reply.extensions).map_err(|err| {
            tracing::warn!(error = %err, "invalid Sandbox policy response");
            DemandError::Query(Code::DataLoss)
        })?;
        // Refresh slightly early while respecting the policy's maximum TTL.
        let ttl = ttl - ttl.mul_f64(rand::random_range(0.0..0.1));
        Ok(CachedPolicy { profile, ttl })
    }

    async fn rpc<T>(
        &self,
        message: T,
    ) -> Result<(SandboxQueryServiceClient<Channel>, Request<T>), DemandError> {
        let (channel, token_path) = self
            .connection
            .lock()
            .unwrap()
            .clone()
            .ok_or(DemandError::Closed)?;
        let token = read_bearer(&token_path).await.map_err(|err| {
            tracing::warn!(error = %err, "read Sandbox query credential");
            DemandError::Query(Code::Unauthenticated)
        })?;
        let mut req = Request::new(message);
        req.metadata_mut().insert("authorization", token);
        req.set_timeout(Duration::from_secs(4));
        Ok((
            SandboxQueryServiceClient::new(channel).max_decoding_message_size(i32::MAX as usize),
            req,
        ))
    }
}
