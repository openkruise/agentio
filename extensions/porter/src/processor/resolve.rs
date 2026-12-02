// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use std::{borrow::Cow, sync::Arc, time::Duration};

use tracing::debug;

use crate::{
    discovery::{Client, DemandError, PinnedRequest},
    identity::{Authenticator, ConnectionIdentity, Evidence as IdentityEvidence, WorkloadIdentity},
    view::{ResourceKind, View},
};

pub(super) struct ResolveRequest<'a> {
    pub identity: IdentityEvidence<'a>,
    pub connection_policy: bool,
}

pub(super) struct Resolved {
    pub workload: Arc<View>,
    pub sandbox: Option<Arc<View>>,
    pub profiles: Vec<Arc<View>>,
    pub instance: Option<String>,
}

pub(super) struct Resolver<'a> {
    pub client: &'a Arc<Client>,
    pub authenticator: &'a dyn Authenticator,
    pub cluster_id: &'a str,
    pub timeout: Duration,
    pub sandbox_by_workload: bool,
}

struct RequestSnapshot {
    profiles: Vec<Arc<View>>,
    workload: Arc<View>,
    sandbox: Option<Arc<View>>,
}

#[derive(Clone, Debug, thiserror::Error)]
pub(super) enum ResolveError {
    #[error("TCP policy is unavailable")]
    PolicyUnavailable,
    #[error("deadline exceeded")]
    Timeout,
    #[error("snapshot construction deadline exceeded")]
    Deadline,
    #[error("connection denied")]
    Denied,
    #[error(transparent)]
    Discovery(#[from] DemandError),
    #[error("identity provider failed: {0}")]
    Authentication(tonic::Status),
}

impl Resolver<'_> {
    pub async fn resolve(&self, request: &ResolveRequest<'_>) -> Result<Resolved, ResolveError> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        tokio::time::timeout_at(deadline, async {
            let identity = self
                .authenticator
                .authenticate(request.identity, deadline)
                .await
                .map_err(|status| match status.code() {
                    tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                        ResolveError::Denied
                    }
                    _ => ResolveError::Authentication(status),
                })?;
            if !self.client.sandbox_mode && !identity.sandbox_id.is_empty() {
                debug!(reason = "sandbox_mode_disabled", "request denied");
                return Err(ResolveError::Denied);
            }
            let mut invalidated = self.client.invalidations();
            loop {
                let epoch = *invalidated.borrow_and_update();
                // A clear invalidates all dependencies; retries share the original deadline.
                tokio::select! {
                    biased;
                    _ = invalidated.changed() => continue,
                    result = self.resolve_once(request.connection_policy, &identity, deadline) => {
                        if self.client.current_epoch() == epoch {
                            break result;
                        }
                    }
                }
            }
        })
        .await
        .map_err(|_| ResolveError::Timeout)?
    }

    // Construct the complete candidate before emitting metadata or allowing CONNECT.
    async fn snapshot(
        &self,
        lookup: &str,
        instance: Option<&str>,
        principal: &str,
        sandbox_id: &str,
        request_deadline: tokio::time::Instant,
        connection_policy: bool,
    ) -> Result<RequestSnapshot, ResolveError> {
        let mut dependencies = self
            .client
            .dependencies(ResourceKind::SecurityProfile, Some(request_deadline));
        loop {
            if tokio::time::Instant::now() >= request_deadline {
                return Err(ResolveError::Deadline);
            }
            let mut sandbox_lookup = Cow::Borrowed(sandbox_id);
            let lookup_alias = self.client.sandbox_mode && self.sandbox_by_workload;
            let PinnedRequest {
                workload,
                mut sandbox,
                profiles: captured_profiles,
            } = self
                .client
                .pin_request(
                    lookup,
                    sandbox_id,
                    lookup_alias,
                    connection_policy,
                    Some(request_deadline),
                )
                .await?;
            let View::Workload(source) = workload.value.as_ref() else {
                unreachable!("typed Workload watch")
            };
            if instance.is_none()
                && (source.host_network
                    || source.principal != principal
                    || source.name.is_empty()
                    || source.namespace.is_empty()
                    || source.uid
                        != format!(
                            "{}//Pod/{}/{}",
                            self.cluster_id, source.namespace, source.name
                        ))
            {
                debug!(reason = "fallback_workload_mismatch", "request denied");
                return Err(ResolveError::Denied);
            }
            if captured_profiles.is_none()
                && sandbox_id.is_empty()
                && lookup_alias
                && !source.namespace.is_empty()
                && !source.name.is_empty()
            {
                // Use authenticated WDS identity, never CONNECT name headers.
                sandbox_lookup = Cow::Owned(format!("{}/{}", source.namespace, source.name));
                sandbox = match self
                    .client
                    .pin_sandbox(&sandbox_lookup, Some(request_deadline))
                    .await
                {
                    Ok(resource) => Some(resource),
                    Err(DemandError::NotFound) => None,
                    Err(error) => return Err(error.into()),
                };
            }
            let sandbox = if let Some(resource) = sandbox {
                let (uid, workload_uid, host_instance) = resource.identifiers();
                if (!sandbox_id.is_empty() && uid != sandbox_id)
                    || workload_uid.is_empty()
                    || workload_uid != source.uid
                    || (!host_instance.is_empty() && instance != Some(host_instance))
                {
                    debug!(reason = "sandbox_binding_mismatch", "request denied");
                    return Err(ResolveError::Denied);
                }
                Some(resource.with_policy().await?)
            } else {
                None
            };
            let references = if connection_policy {
                source
                    .profiles
                    .as_deref()
                    .ok_or(ResolveError::PolicyUnavailable)?
            } else {
                &[]
            };
            let profiles = if let Some(profiles) = captured_profiles {
                profiles
            } else {
                let names: Vec<_> = references.iter().map(|r| r.name.clone()).collect();
                let profiles = dependencies.resolve(&names).await;
                // A replacement Workload may have withdrawn a reference that just failed.
                if !self.client.request_is_current(
                    (lookup, &workload),
                    (&sandbox_lookup, sandbox.as_ref()),
                    &names,
                    profiles.as_deref().ok(),
                )? {
                    continue;
                }
                profiles?
            };
            for (reference, profile) in references.iter().zip(&profiles) {
                let View::SecurityProfile(profile) = profile.as_ref() else {
                    unreachable!("typed SecurityProfile watch")
                };
                if !reference.uid.is_empty() && profile.uid != reference.uid {
                    return Err(ResolveError::PolicyUnavailable);
                }
            }
            return Ok(RequestSnapshot {
                profiles,
                workload: workload.value,
                sandbox: sandbox.map(|s| s.value),
            });
        }
    }

    async fn resolve_once(
        &self,
        connection_policy: bool,
        identity: &ConnectionIdentity,
        request_deadline: tokio::time::Instant,
    ) -> Result<Resolved, ResolveError> {
        let sandbox_id = identity.sandbox_id.as_str();
        let (lookup, instance, principal) = match &identity.workload {
            WorkloadIdentity::Instance(instance) => (
                Cow::Borrowed(instance.as_str()),
                Some(instance.as_str()),
                "",
            ),
            WorkloadIdentity::Peer { ip, principal } => {
                (Cow::Owned(format!("/{ip}")), None, principal.as_str())
            }
        };
        let RequestSnapshot {
            workload,
            sandbox,
            profiles,
        } = self
            .snapshot(
                &lookup,
                instance,
                principal,
                sandbox_id,
                request_deadline,
                connection_policy,
            )
            .await?;
        Ok(Resolved {
            profiles,
            workload,
            sandbox,
            instance: instance.map(str::to_owned),
        })
    }
}
