// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use crate::{
    connection,
    destination::{self, PIN_KEY, Target, UPSTREAM_KEY},
    dns, store,
    tcp::Prefix,
};
use envoy_proxy_dynamic_modules_rust_sdk::{
    EnvoyNetworkFilter, EnvoyNetworkFilterConfig, EnvoyNetworkFilterScheduler, NetworkFilter,
    NetworkFilterConfig, abi::envoy_dynamic_module_type_network_connection_close_type as CloseType,
    abi::envoy_dynamic_module_type_network_connection_event as ConnectionEvent,
    abi::envoy_dynamic_module_type_on_network_filter_data_status as Status, envoy_log_error,
};
use serde::Deserialize;
use std::{net::SocketAddr, sync::Arc};

const FILTER_NAME: &str = "envoy_agentio_tcp_policy";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    mode: Mode,
    #[serde(default)]
    dns: dns::Settings,
    #[serde(default)]
    denied_cidrs: Vec<Prefix>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Mode {
    OriginalDst,
    DynamicForward,
    ProxyEndpoint,
}

struct Config {
    mode: Mode,
    dns: Option<Arc<dns::Resolver>>,
    denied_cidrs: Arc<[Prefix]>,
}

pub fn new_config<C: EnvoyNetworkFilterConfig, N: EnvoyNetworkFilter>(
    _: &mut C,
    name: &str,
    bytes: &[u8],
) -> Option<Box<dyn NetworkFilterConfig<N>>> {
    if name != FILTER_NAME {
        return None;
    }
    let result = (|| -> Result<Config, String> {
        let settings: Settings = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let dns = if !matches!(settings.mode, Mode::OriginalDst) {
            Some(dns::Resolver::shared(&settings.dns)?)
        } else {
            None
        };
        Ok(Config {
            mode: settings.mode,
            dns,
            denied_cidrs: settings.denied_cidrs.into(),
        })
    })();
    match result {
        Ok(config) => Some(Box::new(config)),
        Err(error) => {
            envoy_log_error!("invalid TCP policy filter config: {}", error);
            None
        }
    }
}

struct Filter {
    mode: Mode,
    dns: Option<Arc<dns::Resolver>>,
    denied_cidrs: Arc<[Prefix]>,
    policy: Option<store::TcpPolicyView>,
    original: Option<SocketAddr>,
    resolution: Option<dns::PendingResolution>,
    permitted: bool,
}

impl<N: EnvoyNetworkFilter> NetworkFilterConfig<N> for Config {
    fn new_network_filter(&self, _: &mut N) -> Box<dyn NetworkFilter<N>> {
        Box::new(Filter {
            mode: self.mode,
            dns: self.dns.clone(),
            denied_cidrs: self.denied_cidrs.clone(),
            policy: None,
            original: None,
            resolution: None,
            permitted: false,
        })
    }
}

fn deny(envoy: &mut impl EnvoyNetworkFilter, reason: &str) -> Status {
    envoy.close_with_details(CloseType::NoFlush, reason);
    Status::StopIteration
}

impl Filter {
    fn authorize(
        &mut self,
        envoy: &mut impl EnvoyNetworkFilter,
        candidates: Vec<SocketAddr>,
    ) -> Status {
        let selected = match self.mode {
            Mode::ProxyEndpoint => destination::select(candidates, &self.denied_cidrs, |_| true),
            _ => {
                let policy = self.policy.as_ref().expect("origin policy installed");
                let original = self.original.expect("origin address installed");
                let candidates = if candidates.contains(&original) {
                    vec![original]
                } else {
                    candidates
                };
                destination::select(candidates, &self.denied_cidrs, |target| {
                    policy.permits(target)
                })
            }
        };
        let Some(selected) = selected else {
            return deny(envoy, "agentio_tcp_policy_denied");
        };
        if !envoy.set_filter_state_typed(PIN_KEY, selected.to_string().as_bytes()) {
            return deny(envoy, "agentio_tcp_destination_write_failed");
        }
        self.permitted = true;
        Status::Continue
    }

    fn target(&mut self, envoy: &impl EnvoyNetworkFilter) -> Result<Target, &'static str> {
        if matches!(self.mode, Mode::ProxyEndpoint) {
            let endpoint = envoy
                .get_filter_state_bytes(crate::PROXY_ENDPOINT_KEY)
                .ok_or("agentio_proxy_endpoint_missing")?;
            let endpoint = std::str::from_utf8(endpoint.as_slice())
                .map_err(|_| "agentio_proxy_endpoint_invalid")?;
            return destination::target(endpoint, 0);
        }
        let Some(bytes) = envoy.get_filter_state_bytes(store::HASH_KEY) else {
            return Err("agentio_tcp_policy_missing");
        };
        let Some(shared) = store::SharedPolicy::lookup(bytes.as_slice()) else {
            return Err("agentio_tcp_policy_unavailable");
        };
        let end_before = envoy.get_filter_state_bytes(connection::TCP_END_BEFORE_KEY);
        self.policy = match shared.tcp_view(end_before.as_ref().map(|b| b.as_slice())) {
            Ok(policy) => Some(policy),
            Err(error) => {
                envoy_log_error!("invalid TCP policy: {}", error);
                return Err("agentio_tcp_policy_invalid");
            }
        };
        if let Some(value) = envoy.get_filter_state_bytes(UPSTREAM_KEY) {
            let target = std::str::from_utf8(value.as_slice())
                .ok()
                .and_then(|value| value.parse::<SocketAddr>().ok())
                .filter(|target| target.port() > 0);
            let Some(target) = target else {
                return Err("agentio_tcp_destination_invalid");
            };
            self.original = Some(target);
            return Ok(Target::Address(target));
        }
        let (ip, port) = envoy.get_local_address();
        let target = match ip
            .parse::<std::net::IpAddr>()
            .ok()
            .zip(u16::try_from(port).ok())
        {
            Some((ip, port)) if port > 0 => SocketAddr::new(ip.to_canonical(), port),
            _ => return Err("agentio_tcp_destination_invalid"),
        };
        self.original = Some(target);
        if self.dns.is_none() {
            return Ok(Target::Address(target));
        }
        let name = envoy
            .get_filter_state_bytes(b"agentio.tls.outer_sni")
            .or_else(|| envoy.get_requested_server_name());
        let name = match name
            .as_ref()
            .map(|b| std::str::from_utf8(b.as_slice()))
            .transpose()
        {
            Ok(Some(name)) if !name.is_empty() => name.to_owned(),
            Ok(_) => return Ok(Target::Address(target)),
            Err(_) => return Err("agentio_tcp_sni_invalid"),
        };
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            return Ok(Target::Address(SocketAddr::new(ip, target.port())));
        }
        Ok(Target::Hostname(name, target.port()))
    }
}

impl<N: EnvoyNetworkFilter> NetworkFilter<N> for Filter {
    fn on_new_connection(&mut self, envoy: &mut N) -> Status {
        let (name, port) = match self.target(envoy) {
            Ok(Target::Address(address)) => return self.authorize(envoy, vec![address]),
            Ok(Target::Hostname(name, port)) => (name, port),
            Err(reason) => return deny(envoy, reason),
        };
        let dns = self.dns.as_ref().expect("hostname requires a resolver");
        match dns.resolve(name, port, || {
            let scheduler = envoy.new_scheduler();
            move || scheduler.commit(0)
        }) {
            dns::Lookup::Ready(Ok(candidates)) => self.authorize(envoy, candidates),
            dns::Lookup::Ready(Err(error)) => {
                envoy_log_error!("TCP DNS resolution failed: {}", error);
                deny(envoy, "agentio_tcp_dns_failed")
            }
            dns::Lookup::Pending(pending) => {
                self.resolution = Some(pending);
                Status::StopIteration
            }
        }
    }

    fn on_read(&mut self, _: &mut N, _: usize, _: bool) -> Status {
        if self.permitted {
            Status::Continue
        } else {
            Status::StopIteration
        }
    }

    fn on_event(&mut self, _: &mut N, event: ConnectionEvent) {
        if matches!(
            event,
            ConnectionEvent::LocalClose | ConnectionEvent::RemoteClose
        ) {
            // Retire the lookup while the worker still owns the filter. A
            // concurrent scheduler commit may temporarily hold another reference.
            self.resolution = None;
            self.policy = None;
        }
    }

    fn on_scheduled(&mut self, envoy: &mut N, _: u64) {
        // A completion posted before close can run after the lookup was retired.
        let Some(resolution) = self.resolution.take() else {
            return;
        };
        match resolution.finish() {
            Ok(candidates) => {
                if self.authorize(envoy, candidates) == Status::Continue {
                    envoy.continue_reading();
                }
            }
            Err(error) => {
                envoy_log_error!("TCP DNS resolution failed: {}", error);
                deny(envoy, "agentio_tcp_dns_failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_proxy_dynamic_modules_rust_sdk::{EnvoyBuffer, MockEnvoyNetworkFilter};

    fn prefixes(json: &str) -> Arc<[Prefix]> {
        serde_json::from_str::<Vec<Prefix>>(json).unwrap().into()
    }

    fn filter() -> Filter {
        Filter {
            mode: Mode::DynamicForward,
            dns: None,
            denied_cidrs: Arc::default(),
            policy: None,
            original: None,
            resolution: None,
            permitted: false,
        }
    }

    #[test]
    fn connections_share_the_configured_denied_cidrs() {
        let config = Config {
            mode: Mode::OriginalDst,
            dns: None,
            denied_cidrs: prefixes(r#"["10.0.0.0/8"]"#),
        };
        let mut envoy = MockEnvoyNetworkFilter::new();
        let first = config.new_network_filter(&mut envoy);
        let second = config.new_network_filter(&mut envoy);
        assert_eq!(Arc::strong_count(&config.denied_cidrs), 3);
        drop((first, second));
        assert_eq!(Arc::strong_count(&config.denied_cidrs), 1);
    }

    #[test]
    fn close_retires_dns_before_filter_destruction_and_ignores_queued_completion() {
        use std::{sync::mpsc, time::Duration};

        let resolver = dns::Resolver::shared(&dns::Settings::default()).unwrap();
        for close in [ConnectionEvent::LocalClose, ConnectionEvent::RemoteClose] {
            let mut filter = filter();
            let mut envoy = MockEnvoyNetworkFilter::new();
            let (posted, ready) = mpsc::channel();
            let policy = store::SharedPolicy::intern(br#"{"profiles":[]}"#).unwrap();
            let hash = policy.hash().to_string();
            filter.policy = Some(policy.tcp_view(None).unwrap());
            filter.resolution = Some(
                resolver
                    .spawn(async { Ok(vec!["192.0.2.1:443".parse().unwrap()]) }, || {
                        move || posted.send(()).unwrap()
                    })
                    .unwrap(),
            );
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            filter.on_event(&mut envoy, ConnectionEvent::Connected);
            assert!(filter.resolution.is_some());
            filter.on_event(&mut envoy, close);
            assert!(filter.resolution.is_none());
            assert!(store::SharedPolicy::lookup(hash.as_bytes()).is_none());
            filter.on_scheduled(&mut envoy, 0);
            assert!(!filter.permitted);
        }
    }

    #[test]
    fn proxy_candidates_use_only_the_gateway_denied_cidrs() {
        let mut filter = filter();
        filter.mode = Mode::ProxyEndpoint;
        filter.denied_cidrs = prefixes(r#"["192.0.2.20/32"]"#);
        let mut envoy = MockEnvoyNetworkFilter::new();
        envoy
            .expect_get_filter_state_bytes()
            .withf(|key| key == crate::PROXY_ENDPOINT_KEY)
            .once()
            .returning(|_| Some(EnvoyBuffer::new(b"proxy.example:8443")));
        assert_eq!(
            filter.target(&envoy),
            Ok(Target::Hostname("proxy.example".into(), 8443))
        );
        envoy
            .expect_close_with_details()
            .withf(|_, reason| reason == "agentio_tcp_policy_denied")
            .once()
            .return_const(());
        let blocked = "192.0.2.20:8443".parse().unwrap();
        assert_eq!(
            filter.authorize(&mut envoy, vec![blocked]),
            Status::StopIteration
        );
        envoy
            .expect_set_filter_state_typed()
            .withf(|key, value| key == PIN_KEY && value == b"192.0.2.21:8443")
            .once()
            .return_const(true);
        assert_eq!(
            filter.authorize(
                &mut envoy,
                vec![blocked, "192.0.2.21:8443".parse().unwrap()]
            ),
            Status::Continue
        );
    }

    #[test]
    fn resolved_destination_uses_the_supplied_policy_view() {
        for prefix_only in [true, false] {
            let owner = store::SharedPolicy::intern(br#"{"profiles":[
                {"uid":"first","tcpPolicy":{"rules":[{"name":"private","match":[{"cidrs":["10.0.0.0/8"]}],"action":"TCP_ACTION_DENY"}]}},
                {"uid":"matched","tcpPolicy":{"rules":[{"name":"deny","match":[{}],"action":"TCP_ACTION_DENY"}]}}
            ]}"#).unwrap();
            let hash = owner.hash().to_string();
            let mut filter = filter();
            filter.dns = Some(dns::Resolver::shared(&dns::Settings::default()).unwrap());
            let mut envoy = MockEnvoyNetworkFilter::new();
            envoy
                .expect_get_filter_state_bytes()
                .returning(move |key| match key {
                    store::HASH_KEY => Some(EnvoyBuffer::new(hash.as_bytes())),
                    connection::TCP_END_BEFORE_KEY => {
                        prefix_only.then(|| EnvoyBuffer::new(b"matched"))
                    }
                    UPSTREAM_KEY => None,
                    b"agentio.tls.outer_sni" => Some(EnvoyBuffer::new(b"203.0.113.8")),
                    _ => panic!("unexpected filter state key"),
                });
            envoy
                .expect_get_local_address()
                .return_const(("192.0.2.1".to_owned(), 443));
            if prefix_only {
                envoy
                    .expect_set_filter_state_typed()
                    .withf(|key, value| key == PIN_KEY && value == b"203.0.113.8:443")
                    .times(1)
                    .return_const(true);
            } else {
                envoy
                    .expect_close_with_details()
                    .withf(|_, reason| reason == "agentio_tcp_policy_denied")
                    .times(1)
                    .return_const(());
            }
            assert_eq!(
                filter.on_new_connection(&mut envoy),
                if prefix_only {
                    Status::Continue
                } else {
                    Status::StopIteration
                }
            );
        }
    }

    #[test]
    fn explicit_upstream_is_authorized_without_sni_or_local_address_fallback() {
        for (target, allowed) in [
            ("203.0.113.8:8443", true),
            ("10.1.2.3:8443", false),
            ("invalid", false),
            ("203.0.113.8:0", false),
        ] {
            let owner = store::SharedPolicy::intern(br#"{"profiles":[]}"#).unwrap();
            let hash = owner.hash().to_string();
            let mut filter = filter();
            filter.dns = Some(dns::Resolver::shared(&dns::Settings::default()).unwrap());
            filter.denied_cidrs = prefixes(r#"["10.0.0.0/8"]"#);
            let mut envoy = MockEnvoyNetworkFilter::new();
            envoy
                .expect_get_filter_state_bytes()
                .returning(move |key| match key {
                    store::HASH_KEY => Some(EnvoyBuffer::new(hash.as_bytes())),
                    connection::TCP_END_BEFORE_KEY => None,
                    UPSTREAM_KEY => Some(EnvoyBuffer::new(target.as_bytes())),
                    _ => panic!("unexpected fallback"),
                });
            if allowed {
                envoy
                    .expect_set_filter_state_typed()
                    .withf(|key, value| key == PIN_KEY && value == b"203.0.113.8:8443")
                    .times(1)
                    .return_const(true);
            } else {
                envoy.expect_close_with_details().times(1).return_const(());
            }
            assert_eq!(
                filter.on_new_connection(&mut envoy),
                if allowed {
                    Status::Continue
                } else {
                    Status::StopIteration
                }
            );
        }
    }

    #[test]
    fn mode_is_explicit_and_config_is_validated() {
        for mode in ["ORIGINAL_DST", "DYNAMIC_FORWARD"] {
            let config: Settings = serde_json::from_value(
                serde_json::json!({"mode":mode,"denied_cidrs":["10.0.0.0/8"]}),
            )
            .unwrap();
            assert_eq!(config.denied_cidrs.len(), 1);
        }
        for json in [
            r#"{}"#,
            r#"{"mode":"AUTO"}"#,
            r#"{"mode":"ORIGINAL_DST","unknown_option":true}"#,
            r#"{"mode":"ORIGINAL_DST","denied_cidrs":["invalid"]}"#,
        ] {
            assert!(serde_json::from_str::<Settings>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn denied_cidrs_override_even_an_empty_profile_view() {
        let owner = store::SharedPolicy::intern(br#"{"profiles":[{"uid":"pass"}]}"#).unwrap();
        let mut filter = filter();
        filter.policy = Some(owner.tcp_view(Some(b"pass")).unwrap());
        filter.original = Some("192.0.2.1:8443".parse().unwrap());
        filter.denied_cidrs = prefixes(r#"["203.0.113.0/24"]"#);
        let mut envoy = MockEnvoyNetworkFilter::new();
        envoy.expect_close_with_details().times(1).return_const(());
        assert_eq!(
            filter.authorize(&mut envoy, vec!["203.0.113.8:8443".parse().unwrap()]),
            Status::StopIteration
        );
    }

    #[test]
    fn raw_tcp_is_authorized_and_pinned_before_proxy_initialization() {
        const P:&[u8]=br#"{"profiles":[
          {"uid":"a","tcpPolicy":{"rules":[{"name":"deny-private","match":[{"cidrs":["10.0.0.0/8"]}],"action":"TCP_ACTION_DENY"}]}}
        ]}"#;
        for (ip, allowed) in [("203.0.113.8", true), ("10.1.2.3", false)] {
            let mut filter = filter();
            let owner = store::SharedPolicy::intern(P).unwrap();
            let hash = owner.hash().to_string();
            let mut envoy = MockEnvoyNetworkFilter::new();
            envoy
                .expect_get_filter_state_bytes()
                .withf(|k| k == store::HASH_KEY)
                .returning(move |_| Some(EnvoyBuffer::new(hash.as_bytes())));
            envoy
                .expect_get_filter_state_bytes()
                .withf(|k| k == connection::TCP_END_BEFORE_KEY || k == UPSTREAM_KEY)
                .returning(|_| None);
            envoy
                .expect_get_local_address()
                .return_const((ip.to_owned(), 443));
            if allowed {
                envoy
                    .expect_set_filter_state_typed()
                    .withf(|k, v| k == PIN_KEY && v == b"203.0.113.8:443")
                    .times(1)
                    .return_const(true);
            } else {
                envoy
                    .expect_close_with_details()
                    .withf(|_, reason| reason == "agentio_tcp_policy_denied")
                    .times(1)
                    .return_const(());
            }
            assert_eq!(
                filter.on_new_connection(&mut envoy),
                if allowed {
                    Status::Continue
                } else {
                    Status::StopIteration
                }
            );
            assert_eq!(
                filter.on_read(&mut envoy, 100, false),
                if allowed {
                    Status::Continue
                } else {
                    Status::StopIteration
                }
            );
        }
    }

    #[test]
    fn missing_and_released_hashes_fail_before_destination_selection() {
        let owner = store::SharedPolicy::intern(br#"{"profiles":[]}"#).unwrap();
        let hash = owner.hash().to_string();
        drop(owner);
        for value in [None, Some("invalid".to_owned()), Some(hash)] {
            let mut filter = filter();
            let mut envoy = MockEnvoyNetworkFilter::new();
            envoy
                .expect_get_filter_state_bytes()
                .withf(|key| key == store::HASH_KEY)
                .returning(move |_| value.as_ref().map(|s| EnvoyBuffer::new(s.as_bytes())));
            envoy.expect_close_with_details().times(1).return_const(());
            assert_eq!(filter.on_new_connection(&mut envoy), Status::StopIteration);
            assert_eq!(filter.on_read(&mut envoy, 10, false), Status::StopIteration);
        }
    }

    #[test]
    fn resolved_target_rechecks_prefix_and_does_not_fall_back_from_original() {
        let p=store::SharedPolicy::intern(br#"{"profiles":[
          {"uid":"a","tcpPolicy":{"rules":[{"name":"deny","match":[{"cidrs":["10.0.0.0/8"]}],"action":"TCP_ACTION_DENY"}]}},
          {"uid":"b","tcpPolicy":{"rules":[{"name":"own","match":[{}],"action":"TCP_ACTION_DENY"}]}}
        ]}"#).unwrap();
        let mut filter = filter();
        filter.policy = Some(p.tcp_view(Some(b"b")).unwrap());
        filter.original = Some("10.1.2.3:443".parse().unwrap());
        let mut envoy = MockEnvoyNetworkFilter::new();
        envoy.expect_close_with_details().times(1).return_const(());
        assert_eq!(
            filter.authorize(
                &mut envoy,
                vec![
                    "10.1.2.3:443".parse().unwrap(),
                    "203.0.113.8:443".parse().unwrap()
                ]
            ),
            Status::StopIteration
        );
        filter.original = Some("192.0.2.1:443".parse().unwrap());
        envoy
            .expect_set_filter_state_typed()
            .withf(|k, v| k == PIN_KEY && v == b"203.0.113.8:443")
            .times(1)
            .return_const(true);
        assert_eq!(
            filter.authorize(
                &mut envoy,
                vec![
                    "10.1.2.3:443".parse().unwrap(),
                    "203.0.113.8:443".parse().unwrap()
                ]
            ),
            Status::Continue
        );
    }
}
