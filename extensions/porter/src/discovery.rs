// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

//! Demand-only Delta ADS with bounded retained interests. A generation survives
//! concurrent waiters; deletion ends that generation even if a new one is acquired.
//! Network backpressure never holds the state lock or stops receiving responses.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail};
use futures_util::future::try_join_all;
use lru::LruCache;
use tokio::{
    sync::{Notify, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    metrics::{DemandResult, Eviction, Metrics, ResourceType},
    view::{self, ResourceKind, View},
    wire::ads::{self, DeltaDiscoveryRequest as Request, DeltaDiscoveryResponse as Response, Node},
};

const DISCONNECT_GRACE: Duration = Duration::from_secs(5);

mod sandbox_query;
mod transport;
pub use transport::TransportConfig;

#[cfg(test)]
mod query_bench;
#[cfg(test)]
mod query_corpus;
#[cfg(test)]
mod query_tests;
#[cfg(test)]
mod tcp_tests;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug)]
enum Outcome {
    Pending,
    Ready(Arc<View>),
    Missing,
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DemandError {
    #[error("invalid resource name")]
    InvalidName,
    #[error("Sandbox query failed: {0}")]
    Query(tonic::Code),
    #[error("resource not found")]
    NotFound,
    #[error("resource alias is ambiguous")]
    Ambiguous,
    #[error("resource watch closed")]
    Closed,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ResourceKey {
    kind: ResourceKind,
    name: String,
}

struct Generation {
    id: u64,
    // The epoch invalidates values still held by in-flight callers after disconnect.
    value: watch::Sender<(u64, Outcome)>,
}

struct Entry {
    generation: Arc<Generation>,
    users: usize,
}

struct Resource {
    value: Arc<View>,
    aliases: Vec<String>,
}

#[derive(Default)]
struct TypeState {
    // Set only after the first accepted response on the current ADS stream.
    synced: bool,
    resources: HashMap<String, Resource>,
    aliases: HashMap<String, HashSet<String>>,
    entries: HashMap<String, Entry>,
    dirty: HashSet<String>,
    ack: Option<(String, Option<ads::Status>)>,
}

impl TypeState {
    fn interested(&self, name: &str, aliases: &[String]) -> bool {
        self.entries.contains_key(name) || aliases.iter().any(|a| self.entries.contains_key(a))
    }

    fn resolve(&self, name: &str) -> Outcome {
        if !self.synced {
            return Outcome::Pending;
        }
        let canonical = match self.aliases.get(name) {
            Some(owners) if owners.len() != 1 => return Outcome::Ambiguous,
            Some(owners) => owners.iter().next().unwrap().as_str(),
            None => name,
        };
        self.resources
            .get(canonical)
            .map(|resource| Outcome::Ready(resource.value.clone()))
            .unwrap_or(Outcome::Pending)
    }

    fn remove_resource(&mut self, name: &str) -> Option<Resource> {
        let resource = self.resources.remove(name)?;
        for alias in &resource.aliases {
            if let Some(owners) = self.aliases.get_mut(alias) {
                owners.remove(name);
                if owners.is_empty() {
                    self.aliases.remove(alias);
                }
            }
        }
        Some(resource)
    }

    fn release(&mut self, name: &str) {
        let owners = self
            .aliases
            .get(name)
            .map(|owners| owners.iter().cloned().collect::<Vec<_>>())
            .unwrap_or_else(|| vec![name.into()]);
        for owner in owners {
            if self
                .resources
                .get(&owner)
                .is_some_and(|resource| !self.interested(&owner, &resource.aliases))
            {
                self.remove_resource(&owner);
            }
        }
    }
}

struct State {
    types: [TypeState; ResourceKind::ALL.len()],
    idle: LruCache<ResourceKey, Instant>,
    next_generation: u64,
    disconnected: bool,
    grace_deadline: Option<Instant>,
}

#[derive(Clone, Copy)]
pub struct CacheConfig {
    pub idle_ttl: Duration,
    pub max_entries: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            idle_ttl: Duration::from_secs(600),
            max_entries: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum SandboxSource {
    Xds,
    Rpc,
}

pub struct Client {
    query: Option<Arc<sandbox_query::SandboxQuery>>,
    pub(crate) sandbox_mode: bool,
    state: Mutex<State>,
    epoch: AtomicU64,
    invalidated: watch::Sender<u64>,
    config: CacheConfig,
    wake: Notify,
    expiry: Notify,
    ready: watch::Sender<bool>,
    pub metrics: Arc<Metrics>,
}

impl Client {
    pub fn new(config: CacheConfig, metrics: Arc<Metrics>, sandbox_mode: bool) -> Arc<Self> {
        Self::with_sandbox_source(config, metrics, sandbox_mode.then_some(SandboxSource::Xds))
    }

    pub fn with_sandbox_source(
        config: CacheConfig,
        metrics: Arc<Metrics>,
        source: Option<SandboxSource>,
    ) -> Arc<Self> {
        Arc::new(Self {
            query: (source == Some(SandboxSource::Rpc)).then(|| {
                Arc::new(sandbox_query::SandboxQuery::new(
                    config.max_entries,
                    metrics.clone(),
                ))
            }),
            sandbox_mode: source.is_some(),
            state: Mutex::new(State {
                types: Default::default(),
                idle: LruCache::unbounded(),
                next_generation: 0,
                disconnected: false,
                grace_deadline: None,
            }),
            epoch: AtomicU64::new(0),
            invalidated: watch::channel(0).0,
            config,
            wake: Notify::new(),
            expiry: Notify::new(),
            ready: watch::channel(false).0,
            metrics,
        })
    }

    fn uses_ads(&self, kind: ResourceKind) -> bool {
        kind != ResourceKind::Sandbox || (self.sandbox_mode && self.query.is_none())
    }

    pub fn readiness(&self) -> watch::Receiver<bool> {
        self.ready.subscribe()
    }

    pub(crate) fn invalidations(&self) -> watch::Receiver<u64> {
        self.invalidated.subscribe()
    }

    pub(crate) fn current_epoch(&self) -> u64 {
        let _state = self.current_state();
        self.epoch.load(Ordering::Acquire)
    }

    fn size(state: &State) -> usize {
        state
            .types
            .iter()
            .map(|type_state| type_state.entries.len())
            .sum()
    }

    fn publish_size(&self, state: &State) {
        self.metrics.cache.set(if self.retained() {
            Self::size(state) as i64
        } else {
            0
        });
    }

    fn retained(&self) -> bool {
        self.config.max_entries > 0 || !self.config.idle_ttl.is_zero()
    }

    fn remove(&self, state: &mut State, key: &ResourceKey) {
        state.idle.pop(key);
        let type_state = &mut state.types[key.kind.index()];
        type_state.entries.remove(&key.name);
        type_state.dirty.insert(key.name.clone());
        type_state.release(&key.name);
        self.wake.notify_one();
    }

    fn prune(&self, state: &mut State, now: Instant) {
        let mut evicted = false;
        while let Some((key, last)) = state.idle.peek_lru() {
            let capacity =
                self.config.max_entries > 0 && Self::size(state) > self.config.max_entries;
            let expired = !self.config.idle_ttl.is_zero()
                && now.duration_since(*last) >= self.config.idle_ttl;
            if !capacity && !expired {
                break;
            }
            let key = key.clone();
            self.metrics
                .cache_evictions
                .get_or_create(&Eviction {
                    resource_type: key.kind.type_url(),
                    reason: if expired { "idle_ttl" } else { "capacity" },
                })
                .inc();
            self.remove(state, &key);
            evicted = true;
        }
        if evicted {
            self.publish_size(state);
        }
    }

    fn acquire(self: &Arc<Self>, kind: ResourceKind, name: &str) -> Result<Lease, DemandError> {
        if name.is_empty() || name == "*" {
            return Err(DemandError::InvalidName);
        }
        let mut state = self.current_state();
        let now = Instant::now();
        self.prune(&mut state, now);
        Ok(self.acquire_locked(&mut state, kind, name, now))
    }

    fn acquire_locked(
        self: &Arc<Self>,
        state: &mut State,
        kind: ResourceKind,
        name: &str,
        now: Instant,
    ) -> Lease {
        let key = ResourceKey {
            kind,
            name: name.into(),
        };
        state.idle.pop(&key);
        if !state.types[kind.index()].entries.contains_key(name) {
            state.next_generation += 1;
            let generation = Arc::new(Generation {
                id: state.next_generation,
                value: watch::channel((
                    self.epoch.load(Ordering::Relaxed),
                    state.types[kind.index()].resolve(name),
                ))
                .0,
            });
            state.types[kind.index()].entries.insert(
                name.into(),
                Entry {
                    generation,
                    users: 0,
                },
            );
            state.types[kind.index()].dirty.insert(name.into());
            self.wake.notify_one();
            self.prune(state, now);
            self.publish_size(state);
        }
        let entry = state.types[kind.index()].entries.get_mut(name).unwrap();
        entry.users += 1;
        let generation = entry.generation.clone();
        Lease {
            client: self.clone(),
            key,
            generation,
            success: false,
        }
    }

    /// Wait for a resource within the caller's shared request budget.
    ///
    /// The caller enforces the timeout. `request_deadline` only classifies a
    /// dropped pending demand as a timeout rather than another cancellation.
    pub async fn demand(
        self: &Arc<Self>,
        kind: ResourceKind,
        name: &str,
        request_deadline: Option<Instant>,
    ) -> Result<Arc<View>, DemandError> {
        if !self.uses_ads(kind) {
            return Ok(self
                .pin_sandbox(name, request_deadline)
                .await?
                .with_policy()
                .await?
                .value);
        }
        if name.is_empty() || name == "*" {
            return Err(DemandError::InvalidName);
        }
        let mut lease = {
            let mut state = self.current_state();
            let now = Instant::now();
            self.prune(&mut state, now);
            if let Some(value) = self.ready_value(&state, kind, name) {
                self.refresh_idle(&mut state, kind, name, now);
                drop(state);
                self.record_hits(kind, 1);
                return Ok(value);
            }
            self.acquire_locked(&mut state, kind, name, now)
        };
        self.wait(&mut lease, request_deadline).await
    }

    pub(crate) async fn pin_sandbox(
        self: &Arc<Self>,
        name: &str,
        deadline: Option<Instant>,
    ) -> Result<PinnedSandbox, DemandError> {
        if let Some(query) = &self.query {
            if name.is_empty() || name == "*" {
                return Err(DemandError::InvalidName);
            }
            return Ok(PinnedSandbox::Query(
                query.clone(),
                query.binding(name).await?,
            ));
        }
        self.finish_pin(self.acquire(ResourceKind::Sandbox, name)?, deadline)
            .await
            .map(PinnedSandbox::Ads)
    }

    async fn finish_pin(
        &self,
        mut lease: Lease,
        request_deadline: Option<Instant>,
    ) -> Result<PinnedView, DemandError> {
        let value = self.wait(&mut lease, request_deadline).await?;
        Ok(PinnedView {
            value,
            _lease: Some(lease),
        })
    }

    pub(crate) fn dependencies(
        self: &Arc<Self>,
        kind: ResourceKind,
        deadline: Option<Instant>,
    ) -> DependencySet {
        DependencySet {
            client: self.clone(),
            kind,
            deadline,
            leases: Vec::new(),
            failures: HashMap::new(),
        }
    }

    async fn wait(
        &self,
        lease: &mut Lease,
        request_deadline: Option<Instant>,
    ) -> Result<Arc<View>, DemandError> {
        let kind = lease.key.kind;
        let ready = match self.current(&lease.generation.value.borrow()) {
            Outcome::Ready(value) => Some(value.clone()),
            _ => None,
        };
        self.metrics
            .cache_lookups
            .get_or_create(&DemandResult {
                resource_type: kind.type_url(),
                result: if ready.is_some() { "hit" } else { "miss" },
            })
            .inc();
        if let Some(value) = ready {
            lease.success = true;
            return Ok(value);
        }
        let mut receiver = lease.generation.value.subscribe();
        let mut measurement: Option<WaitMeasurement> = None;
        loop {
            let outcome = self.current(&receiver.borrow_and_update()).clone();
            let result = match outcome {
                Outcome::Ready(value) => Some(Ok(value)),
                Outcome::Missing => Some(Err(DemandError::NotFound)),
                Outcome::Ambiguous => Some(Err(DemandError::Ambiguous)),
                Outcome::Pending => None,
            };
            if let Some(result) = result {
                lease.success = result.is_ok();
                if let Some(m) = measurement.as_mut() {
                    m.result = match &result {
                        Ok(_) => "success",
                        Err(DemandError::NotFound) => "not_found",
                        Err(_) => "error",
                    };
                }
                return result;
            }
            if measurement.is_none() {
                measurement = Some(WaitMeasurement::new(
                    self.metrics.clone(),
                    kind,
                    request_deadline,
                ));
            }
            if receiver.changed().await.is_err() {
                measurement.as_mut().unwrap().result = "error";
                return Err(DemandError::Closed);
            }
        }
    }

    /// Resolve an ordered dependency set. Complete hot sets share one cache lock;
    /// cold sets use the normal coalesced, concurrent demand path.
    pub async fn demand_many(
        self: &Arc<Self>,
        kind: ResourceKind,
        names: &[String],
        request_deadline: Option<Instant>,
    ) -> Result<Vec<Arc<View>>, DemandError> {
        self.dependencies(kind, request_deadline)
            .resolve(names)
            .await
    }

    /// Recheck the request's ADS resources together after waiting for its dependencies.
    /// A Sandbox read by RPC keeps the value returned by that lookup.
    pub(crate) fn request_is_current(
        &self,
        workload: (&str, &PinnedView),
        sandbox: (&str, Option<&PinnedView>),
        profile_names: &[String],
        profiles: Option<&[Arc<View>]>,
    ) -> Result<bool, DemandError> {
        let state = self.state.lock().unwrap();
        let lookup = |kind: ResourceKind, name: &str| match state.types[kind.index()].resolve(name)
        {
            Outcome::Ready(value) => Ok(Some(value)),
            Outcome::Ambiguous => Err(DemandError::Ambiguous),
            Outcome::Missing | Outcome::Pending => Ok(None),
        };
        let (name, workload) = workload;
        let mut current = lookup(ResourceKind::Workload, name)?
            .is_some_and(|value| Arc::ptr_eq(&workload.value, &value));
        let (name, sandbox) = sandbox;
        if !name.is_empty() && self.uses_ads(ResourceKind::Sandbox) {
            current &= match (sandbox, lookup(ResourceKind::Sandbox, name)?) {
                (Some(before), Some(after)) => Arc::ptr_eq(&before.value, &after),
                (None, None) => true,
                _ => false,
            };
        }
        for (i, name) in profile_names.iter().enumerate() {
            let value = lookup(ResourceKind::SecurityProfile, name)?;
            if let Some(profiles) = profiles {
                current &= value.is_some_and(|after| Arc::ptr_eq(&profiles[i], &after));
            }
        }
        Ok(current)
    }

    fn ready_value(&self, state: &State, kind: ResourceKind, name: &str) -> Option<Arc<View>> {
        let entry = state.types[kind.index()].entries.get(name)?;
        match self.current(&entry.generation.value.borrow()) {
            Outcome::Ready(value) => Some(value.clone()),
            _ => None,
        }
    }

    // A retained idle entry is already in the LRU. Promote it without removing
    // its node; an in-use entry will get its idle timestamp on final release.
    fn refresh_idle(&self, state: &mut State, kind: ResourceKind, name: &str, now: Instant) {
        if self.retained()
            && let Some(last) = state.idle.get_mut(&ResourceKey {
                kind,
                name: name.to_owned(),
            })
        {
            *last = now;
        }
    }

    fn record_hits(&self, kind: ResourceKind, count: usize) {
        self.metrics
            .cache_lookups
            .get_or_create(&DemandResult {
                resource_type: kind.type_url(),
                result: "hit",
            })
            .inc_by(count as u64);
    }

    /// Capture a complete ready Workload and its ordered policy dependencies under
    /// one lock. On a miss, hold the root subscriptions until the caller recaptures.
    pub(crate) async fn pin_request(
        self: &Arc<Self>,
        workload: &str,
        sandbox: &str,
        lookup_alias: bool,
        connection_policy: bool,
        deadline: Option<Instant>,
    ) -> Result<PinnedRequest, DemandError> {
        if !sandbox.is_empty() && !self.uses_ads(ResourceKind::Sandbox) {
            let (w, s) = tokio::try_join!(
                self.finish_pin(self.acquire(ResourceKind::Workload, workload)?, deadline),
                self.pin_sandbox(sandbox, deadline)
            )?;
            return Ok(PinnedRequest {
                workload: w,
                sandbox: Some(s),
                profiles: None,
            });
        }
        if workload.is_empty() || workload == "*" || sandbox == "*" {
            return Err(DemandError::InvalidName);
        }
        let (workload_lease, sandbox_lease) = {
            let mut state = self.current_state();
            let now = Instant::now();
            self.prune(&mut state, now);
            if let Some(hit) = self.cached_request(
                &mut state,
                workload,
                sandbox,
                lookup_alias,
                connection_policy,
                now,
            ) {
                drop(state);
                self.record_hits(ResourceKind::Workload, 1);
                if hit.sandbox.is_some() {
                    self.record_hits(ResourceKind::Sandbox, 1);
                }
                if let Some(profiles) = &hit.profiles
                    && !profiles.is_empty()
                {
                    self.record_hits(ResourceKind::SecurityProfile, profiles.len());
                }
                return Ok(hit);
            }
            (
                self.acquire_locked(&mut state, ResourceKind::Workload, workload, now),
                (!sandbox.is_empty())
                    .then(|| self.acquire_locked(&mut state, ResourceKind::Sandbox, sandbox, now)),
            )
        };
        let (workload, sandbox) = match sandbox_lease {
            Some(lease) => {
                let (w, s) = tokio::try_join!(
                    self.finish_pin(workload_lease, deadline),
                    self.finish_pin(lease, deadline)
                )?;
                (w, Some(PinnedSandbox::Ads(s)))
            }
            None => (self.finish_pin(workload_lease, deadline).await?, None),
        };
        Ok(PinnedRequest {
            workload,
            sandbox,
            profiles: None,
        })
    }

    fn cached_request(
        &self,
        state: &mut State,
        workload: &str,
        sandbox: &str,
        lookup_alias: bool,
        connection_policy: bool,
        now: Instant,
    ) -> Option<PinnedRequest> {
        // An implicit Sandbox lookup needs a live ADS interest to complete here.
        // Leave its miss to the ordinary subscription path without probing WDS twice.
        if sandbox.is_empty()
            && lookup_alias
            && (!self.uses_ads(ResourceKind::Sandbox)
                || state.types[ResourceKind::Sandbox.index()]
                    .entries
                    .is_empty())
        {
            return None;
        }
        let workload_value = self.ready_value(state, ResourceKind::Workload, workload)?;
        let View::Workload(source) = workload_value.as_ref() else {
            unreachable!("typed Workload watch")
        };
        let references = if connection_policy {
            source.profiles.as_deref()?
        } else {
            &[]
        };
        let alias;
        let sandbox_name = if sandbox.is_empty()
            && lookup_alias
            && !source.namespace.is_empty()
            && !source.name.is_empty()
        {
            alias = format!("{}/{}", source.namespace, source.name);
            &alias
        } else {
            sandbox
        };
        let sandbox_value = if sandbox_name.is_empty() {
            None
        } else {
            Some(self.ready_value(state, ResourceKind::Sandbox, sandbox_name)?)
        };
        let mut profiles = Vec::with_capacity(references.len());
        for reference in references {
            profiles.push(self.ready_value(
                state,
                ResourceKind::SecurityProfile,
                &reference.name,
            )?);
        }
        self.refresh_idle(state, ResourceKind::Workload, workload, now);
        if sandbox_value.is_some() {
            self.refresh_idle(state, ResourceKind::Sandbox, sandbox_name, now);
        }
        for reference in references {
            self.refresh_idle(state, ResourceKind::SecurityProfile, &reference.name, now);
        }
        Some(PinnedRequest {
            workload: PinnedView {
                value: workload_value,
                _lease: None,
            },
            sandbox: sandbox_value.map(|value| {
                PinnedSandbox::Ads(PinnedView {
                    value,
                    _lease: None,
                })
            }),
            profiles: Some(profiles),
        })
    }

    fn cached_many(&self, kind: ResourceKind, names: &[String]) -> Option<Vec<Arc<View>>> {
        let mut state = self.current_state();
        let now = Instant::now();
        self.prune(&mut state, now);
        let mut values = Vec::with_capacity(names.len());
        for name in names {
            values.push(self.ready_value(&state, kind, name)?);
        }
        for name in names {
            self.refresh_idle(&mut state, kind, name, now);
        }
        drop(state);
        self.record_hits(kind, names.len());
        Some(values)
    }

    // The epoch invalidates outcomes held by callers across disconnects.
    // Missing ends a generation and remains terminal even if its removed entry
    // is no longer in the cache.
    fn current<'a>(&self, value: &'a (u64, Outcome)) -> &'a Outcome {
        if matches!(value.1, Outcome::Missing) || value.0 == self.epoch.load(Ordering::Acquire) {
            &value.1
        } else {
            &Outcome::Pending
        }
    }

    pub async fn expire(self: Arc<Self>, stop: CancellationToken) {
        loop {
            let deadline = {
                let mut state = self.current_state();
                self.prune(&mut state, Instant::now());
                let idle = if self.config.idle_ttl.is_zero() {
                    None
                } else {
                    state
                        .idle
                        .peek_lru()
                        .map(|(_, t)| *t + self.config.idle_ttl)
                };
                idle.into_iter().chain(state.grace_deadline).min()
            };
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = self.expiry.notified() => {},
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }

    fn disconnected(&self) {
        let mut state = self.state.lock().unwrap();
        if !state.disconnected {
            state.disconnected = true;
            state.grace_deadline = Some(Instant::now() + DISCONNECT_GRACE);
        }
        self.metrics.connected.set(0);
        self.ready.send_replace(false);
        self.expiry.notify_one();
    }

    fn current_state(&self) -> MutexGuard<'_, State> {
        loop {
            let mut state = self.state.lock().unwrap();
            if state
                .grace_deadline
                .is_none_or(|deadline| Instant::now() < deadline)
            {
                return state;
            }
            let retired = self.reset_locked(&mut state);
            drop(state);
            drop(retired);
        }
    }

    fn established(&self) {
        self.reset();
        self.state.lock().unwrap().disconnected = false;
        self.metrics.connected.set(1);
    }

    fn reset(&self) {
        let started = Instant::now();
        let mut state = self.state.lock().unwrap();
        let retired = self.reset_locked(&mut state);
        drop(state);
        // Resource views and idle generations can be large; release them without
        // holding the mutex needed by newly arriving demands.
        drop(retired);
        tracing::debug!(
            reset_us = started.elapsed().as_micros() as u64,
            "invalidated ADS cache"
        );
    }

    fn reset_locked(
        &self,
        state: &mut State,
    ) -> (
        [TypeState; ResourceKind::ALL.len()],
        LruCache<ResourceKey, Instant>,
    ) {
        let mut retired_types = std::mem::take(&mut state.types);
        let retired_idle = std::mem::replace(&mut state.idle, LruCache::unbounded());
        let epoch = self.epoch.fetch_add(1, Ordering::Release) + 1;
        for (type_state, retired) in state.types.iter_mut().zip(&mut retired_types) {
            // Preserve generations owned by waiting callers. Idle interests are
            // rediscovered on demand instead of replaying the historical cache.
            type_state
                .entries
                .extend(retired.entries.extract_if(|_, entry| entry.users > 0));
            for entry in type_state.entries.values() {
                entry
                    .generation
                    .value
                    .send_replace((epoch, Outcome::Pending));
            }
            // Demands arriving after initial() must also reach the new stream.
            type_state.dirty.extend(type_state.entries.keys().cloned());
        }
        state.grace_deadline = None;
        self.invalidated.send_replace(epoch);
        self.wake.notify_one();
        self.publish_size(state);
        self.metrics.connected.set(0);
        self.ready.send_replace(false);
        self.expiry.notify_one();
        (retired_types, retired_idle)
    }

    fn initial(
        &self,
        node: &Node,
        sent_generations: &mut [HashMap<String, u64>; ResourceKind::ALL.len()],
    ) -> Vec<Request> {
        let mut state = self.state.lock().unwrap();
        ResourceKind::ALL
            .into_iter()
            .filter(|kind| self.uses_ads(*kind))
            .map(|kind| {
                let type_state = &mut state.types[kind.index()];
                let mut request = Request {
                    node: Some(node.clone()),
                    type_url: kind.type_url().into(),
                    ..Default::default()
                };
                for (name, entry) in &type_state.entries {
                    // The body is polled before the RPC succeeds. Keep cached
                    // values usable during the handshake, but never replay them.
                    if entry.users == 0
                        || !matches!(
                            self.current(&entry.generation.value.borrow()),
                            Outcome::Pending
                        )
                    {
                        continue;
                    }
                    request.resource_names_subscribe.push(name.clone());
                    sent_generations[kind.index()].insert(name.clone(), entry.generation.id);
                }
                type_state.dirty = HashSet::new();
                type_state.ack = None;
                if request.resource_names_subscribe.is_empty() {
                    request.resource_names_subscribe.push("*".into());
                    request.resource_names_unsubscribe.push("*".into());
                }
                request
            })
            .collect()
    }

    fn outgoing(
        &self,
        sent_generations: &mut [HashMap<String, u64>; ResourceKind::ALL.len()],
    ) -> Vec<Request> {
        let mut state = self.state.lock().unwrap();
        let mut requests = Vec::new();
        let handshaking = state.disconnected;
        for kind in ResourceKind::ALL {
            let type_state = &mut state.types[kind.index()];
            let mut request = Request {
                type_url: kind.type_url().into(),
                ..Default::default()
            };
            for name in std::mem::take(&mut type_state.dirty) {
                match type_state.entries.get(&name) {
                    Some(entry)
                        if (!handshaking
                            || (entry.users > 0
                                && matches!(
                                    self.current(&entry.generation.value.borrow()),
                                    Outcome::Pending
                                )))
                            && sent_generations[kind.index()].get(&name)
                                != Some(&entry.generation.id) =>
                    {
                        sent_generations[kind.index()].insert(name.clone(), entry.generation.id);
                        request.resource_names_subscribe.push(name);
                    }
                    None if sent_generations[kind.index()].remove(&name).is_some() => {
                        request.resource_names_unsubscribe.push(name)
                    }
                    _ => {}
                }
            }
            let ack = type_state.ack.take();
            if ack.is_some()
                || !request.resource_names_subscribe.is_empty()
                || !request.resource_names_unsubscribe.is_empty()
            {
                if let Some((nonce, error)) = ack {
                    request.response_nonce = nonce;
                    request.error_detail = error;
                }
                requests.push(request);
            }
        }
        requests
    }

    fn apply(&self, kind: ResourceKind, response: &Response) -> Result<()> {
        let started = Instant::now();
        let mut seen = HashSet::new();
        for resource in &response.resources {
            if resource.name.is_empty() {
                bail!("empty resource name");
            }
            if resource
                .resource
                .as_ref()
                .is_none_or(|value| value.type_url != response.type_url)
            {
                bail!(
                    "resource {} has a missing or incorrect payload type",
                    resource.name
                );
            }
            if resource.ttl.is_some() {
                bail!("resource {} uses unsupported resource TTL", resource.name);
            }
            if !seen.insert(&resource.name) {
                bail!("duplicate resource {}", resource.name);
            }
            if resource
                .aliases
                .iter()
                .any(|alias| alias.is_empty() || alias == "*")
            {
                bail!("resource {} has an invalid alias", resource.name);
            }
        }
        for name in &response.removed_resources {
            if name.is_empty() || !seen.insert(name) {
                bail!("invalid or conflicting removal {name}");
            }
        }

        // Decode before publication, outside the lock. Reject the entire delta
        // on a projection error. Late updates for released interests are ignored.
        let selected = {
            let state = self.state.lock().unwrap();
            response
                .resources
                .iter()
                .filter(|resource| {
                    state.types[kind.index()].interested(&resource.name, &resource.aliases)
                })
                .collect::<Vec<_>>()
        };
        let selected_at = Instant::now();
        let values = selected
            .into_iter()
            .map(|resource| {
                Ok((
                    resource.name.clone(),
                    Arc::new(
                        view::decode(kind, resource.resource.as_ref().unwrap())
                            .with_context(|| format!("decode resource {}", resource.name))?,
                    ),
                ))
            })
            .collect::<Result<HashMap<_, _>>>()?;
        let decoded_at = Instant::now();
        let mut state = self.state.lock().unwrap();
        let type_state = &mut state.types[kind.index()];
        let mut touched = HashSet::new();
        let mut vanished = HashSet::new();
        if !type_state.synced {
            for name in &response.removed_resources {
                if let Some(old) = type_state.resources.get(name) {
                    vanished.extend(old.aliases.iter().cloned());
                }
            }
            type_state.resources.clear();
            type_state.aliases.clear();
        }
        for resource in &response.resources {
            touched.insert(resource.name.clone());
            touched.extend(resource.aliases.iter().cloned());
            if let Some(old) = type_state.remove_resource(&resource.name) {
                vanished.extend(old.aliases);
            }
            if type_state.interested(&resource.name, &resource.aliases) {
                if let Some(value) = values.get(&resource.name) {
                    for alias in &resource.aliases {
                        type_state
                            .aliases
                            .entry(alias.clone())
                            .or_default()
                            .insert(resource.name.clone());
                    }
                    type_state.resources.insert(
                        resource.name.clone(),
                        Resource {
                            value: value.clone(),
                            aliases: resource.aliases.clone(),
                        },
                    );
                } else {
                    // Acquired while decoding an unsolicited update: its pending
                    // subscribe will request a fresh response.
                }
            }
        }
        for name in &response.removed_resources {
            if let Some(old) = type_state.remove_resource(name) {
                vanished.extend(old.aliases);
            }
            vanished.insert(name.clone());
        }
        type_state.synced = true;
        let epoch = self.epoch.load(Ordering::Relaxed);
        touched.extend(vanished.iter().cloned());
        let mut deleted = Vec::new();
        for name in touched {
            if let Some(entry) = type_state.entries.get(&name) {
                let outcome = type_state.resolve(&name);
                if vanished.contains(&name) && matches!(outcome, Outcome::Pending) {
                    entry
                        .generation
                        .value
                        .send_replace((epoch, Outcome::Missing));
                    deleted.push(name);
                } else {
                    entry.generation.value.send_replace((epoch, outcome));
                }
            }
        }
        for name in deleted {
            self.remove(&mut state, &ResourceKey { kind, name });
        }
        self.publish_size(&state);
        let ready = ResourceKind::ALL
            .into_iter()
            .filter(|kind| self.uses_ads(*kind))
            .all(|kind| state.types[kind.index()].synced);
        self.ready.send_if_modified(|old| {
            if *old == ready {
                false
            } else {
                *old = ready;
                true
            }
        });
        tracing::debug!(
            resource_type = kind.type_url(),
            resources = response.resources.len(),
            select_us = (selected_at - started).as_micros() as u64,
            transform_us = (decoded_at - selected_at).as_micros() as u64,
            publish_us = decoded_at.elapsed().as_micros() as u64,
            total_us = started.elapsed().as_micros() as u64,
            "applied ADS response"
        );
        Ok(())
    }
}

pub(crate) struct PinnedRequest {
    pub workload: PinnedView,
    pub sandbox: Option<PinnedSandbox>,
    /// Present when all dependencies came from one cache publication.
    pub profiles: Option<Vec<Arc<View>>>,
}

// ADS delivers binding and policy together. Query bindings must pass the
// request's workload check before fetching policy for the immutable instance.
pub(crate) enum PinnedSandbox {
    Ads(PinnedView),
    Query(
        Arc<sandbox_query::SandboxQuery>,
        crate::wire::agentio::sandbox::SandboxBinding,
    ),
}

impl PinnedSandbox {
    pub(crate) fn identifiers(&self) -> (&str, &str, &str) {
        match self {
            Self::Ads(pin) => {
                let View::Sandbox(sandbox) = pin.value.as_ref() else {
                    unreachable!("typed Sandbox watch")
                };
                (&sandbox.uid, &sandbox.workload_uid, "")
            }
            Self::Query(_, binding) => (
                &binding.uid,
                &binding.workload_uid,
                &binding.workload_instance,
            ),
        }
    }

    pub(crate) async fn with_policy(self) -> Result<PinnedView, DemandError> {
        match self {
            Self::Ads(pin) => Ok(pin),
            Self::Query(query, binding) => Ok(PinnedView {
                value: query.with_policy(binding).await?,
                _lease: None,
            }),
        }
    }
}

pub(crate) struct PinnedView {
    pub value: Arc<View>,
    _lease: Option<Lease>,
}

// Keep dependency interests and terminal failures local to one snapshot construction.
pub(crate) struct DependencySet {
    client: Arc<Client>,
    kind: ResourceKind,
    deadline: Option<Instant>,
    leases: Vec<Lease>,
    failures: HashMap<String, DemandError>,
}

impl DependencySet {
    pub async fn resolve(&mut self, names: &[String]) -> Result<Vec<Arc<View>>, DemandError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        if self.kind == ResourceKind::Sandbox && self.client.query.is_some() {
            return try_join_all(
                names
                    .iter()
                    .map(|name| self.client.demand(self.kind, name, self.deadline)),
            )
            .await;
        }
        for name in names {
            if let Some(error) = self.failures.get(name) {
                return Err(*error);
            }
        }
        if let Some(values) = self.client.cached_many(self.kind, names) {
            return Ok(values);
        }
        let mut leases = names
            .iter()
            .map(|name| self.client.acquire(self.kind, name))
            .collect::<Result<Vec<_>, _>>()?;
        let client = &self.client;
        let deadline = self.deadline;
        let result = try_join_all(
            leases
                .iter_mut()
                .enumerate()
                .map(|(index, lease)| async move {
                    client
                        .wait(lease, deadline)
                        .await
                        .map_err(|error| (names[index].clone(), error))
                }),
        )
        .await;
        match result {
            Ok(values) => {
                self.leases.extend(leases);
                Ok(values)
            }
            Err((name, error)) => {
                self.failures.insert(name, error);
                Err(error)
            }
        }
    }
}

struct Lease {
    client: Arc<Client>,
    key: ResourceKey,
    generation: Arc<Generation>,
    success: bool,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self.client.state.lock().unwrap();
        if let Some(entry) = state.types[self.key.kind.index()]
            .entries
            .get_mut(&self.key.name)
        {
            if entry.generation.id != self.generation.id {
                return;
            }
            entry.users -= 1;
            // Both bounds disabled bypass the retention manager, as in Go:
            // the underlying demand subscription remains until server deletion.
            if entry.users == 0 && self.client.retained() {
                if !self.success {
                    self.client.remove(&mut state, &self.key);
                    self.client.publish_size(&state);
                } else {
                    let start_timer =
                        state.idle.is_empty() && !self.client.config.idle_ttl.is_zero();
                    let now = Instant::now();
                    state.idle.put(self.key.clone(), now);
                    self.client.prune(&mut state, now);
                    if start_timer {
                        self.client.expiry.notify_one();
                    }
                }
            }
        }
    }
}

struct WaitMeasurement {
    metrics: Arc<Metrics>,
    kind: ResourceKind,
    start: Instant,
    result: &'static str,
    request_deadline: Option<Instant>,
}

impl WaitMeasurement {
    fn new(metrics: Arc<Metrics>, kind: ResourceKind, request_deadline: Option<Instant>) -> Self {
        metrics
            .waiters
            .get_or_create(&ResourceType {
                resource_type: kind.type_url(),
            })
            .inc();
        Self {
            metrics,
            kind,
            start: Instant::now(),
            result: "canceled",
            request_deadline,
        }
    }
}

impl Drop for WaitMeasurement {
    fn drop(&mut self) {
        if self.result == "canceled" && self.request_deadline.is_some_and(|d| Instant::now() >= d) {
            self.result = "timeout";
        }
        self.metrics
            .waiters
            .get_or_create(&ResourceType {
                resource_type: self.kind.type_url(),
            })
            .dec();
        self.metrics
            .wait
            .get_or_create(&DemandResult {
                resource_type: self.kind.type_url(),
                result: self.result,
            })
            .observe(self.start.elapsed().as_secs_f64());
    }
}
