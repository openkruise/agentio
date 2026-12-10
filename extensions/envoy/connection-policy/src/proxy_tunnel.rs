// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

//! The internal listener accepts only state emitted by the final HTTP verifier.
//! The SNI listener evaluates policy against the original destination. This
//! filter checks the proxy socket against the gateway's denied CIDRs.
use crate::{destination, dns, proxy, store, tcp::Prefix};
use envoy_proxy_dynamic_modules_rust_sdk::{
    EnvoyNetworkFilter, EnvoyNetworkFilterScheduler, NetworkFilter, NetworkFilterConfig,
    abi::{
        envoy_dynamic_module_type_network_connection_close_type::NoFlush,
        envoy_dynamic_module_type_on_network_filter_data_status as Status,
    },
};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};

pub const FILTER_NAME: &str = "envoy_agentio_proxy";
pub const STATE_KEY: &[u8] = b"agentio.proxy.authorized";
pub const AUTHORITY_KEY: &[u8] = b"envoy.string";
pub const PLAIN_CLUSTER: &str = "agentio.proxy.http";
pub const TLS_CLUSTER: &str = "agentio.proxy.https";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tunnel {
    pub origin_authority: String,
    pub proxy_address: SocketAddr,
    pub proxy_tls_name: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    sni: bool,
    #[serde(default)]
    dns: dns::Settings,
    #[serde(default)]
    denied_cidrs: Vec<Prefix>,
}
struct Config {
    settings: Arc<Settings>,
    dns: Arc<dns::Resolver>,
}
pub fn new_config<N: EnvoyNetworkFilter>(bytes: &[u8]) -> Option<Box<dyn NetworkFilterConfig<N>>> {
    let settings: Settings = serde_json::from_slice(bytes).ok()?;
    let dns = dns::Resolver::shared(&settings.dns).ok()?;
    Some(Box::new(Config {
        settings: Arc::new(settings),
        dns,
    }))
}
struct Filter {
    settings: Arc<Settings>,
    dns: Arc<dns::Resolver>,
    tls_name: Option<String>,
    origin: String,
    pending: Option<dns::PendingResolution>,
    permitted: bool,
}
impl<N: EnvoyNetworkFilter> NetworkFilterConfig<N> for Config {
    fn new_network_filter(&self, _: &mut N) -> Box<dyn NetworkFilter<N>> {
        Box::new(Filter {
            settings: self.settings.clone(),
            dns: self.dns.clone(),
            tls_name: None,
            origin: String::new(),
            pending: None,
            permitted: false,
        })
    }
}
fn deny(envoy: &mut impl EnvoyNetworkFilter, reason: &str) -> Status {
    envoy.close_with_details(NoFlush, reason);
    Status::StopIteration
}
impl Filter {
    fn pin(&mut self, envoy: &mut impl EnvoyNetworkFilter, candidates: Vec<SocketAddr>) -> Status {
        let Some(address) = destination::select(candidates, &self.settings.denied_cidrs, |_| true)
        else {
            return deny(envoy, "agentio_proxy_tunnel_ip_denied");
        };
        // TCP proxy's CONNECT hostname comes from a typed string object, never
        // from the application headers. Cluster choice is also typed state.
        if !envoy.set_filter_state_typed(destination::PIN_KEY, address.to_string().as_bytes())
            || !envoy.set_filter_state_typed(AUTHORITY_KEY, self.origin.as_bytes())
            || !envoy.set_filter_state_typed(
                b"envoy.tcp_proxy.cluster",
                if self.tls_name.is_some() {
                    TLS_CLUSTER.as_bytes()
                } else {
                    PLAIN_CLUSTER.as_bytes()
                },
            )
        {
            return deny(envoy, "agentio_proxy_tunnel_state_failed");
        }
        if let Some(name) = &self.tls_name
            && !proxy::set_tls_identity(name, |key, value| envoy.set_filter_state_typed(key, value))
        {
            return deny(envoy, "agentio_proxy_tunnel_tls_state_failed");
        }
        self.permitted = true;
        Status::Continue
    }
    fn prepare_tunnel(
        &mut self,
        envoy: &mut impl EnvoyNetworkFilter,
    ) -> Result<SocketAddr, &'static str> {
        let state = envoy
            .get_filter_state_bytes(STATE_KEY)
            .ok_or("agentio_proxy_tunnel_state_missing")?;
        let tunnel: Tunnel = serde_json::from_slice(state.as_slice())
            .map_err(|_| "agentio_proxy_tunnel_state_invalid")?;
        self.origin = tunnel.origin_authority;
        self.tls_name = tunnel.proxy_tls_name;
        Ok(tunnel.proxy_address)
    }
    fn prepare_sni(
        &mut self,
        envoy: &mut impl EnvoyNetworkFilter,
    ) -> Result<(String, u16), &'static str> {
        let hash = envoy
            .get_filter_state_bytes(store::HASH_KEY)
            .ok_or("agentio_proxy_tunnel_policy_missing")?;
        let shared = store::SharedPolicy::lookup(hash.as_slice())
            .ok_or("agentio_proxy_tunnel_policy_missing")?;
        let uid = envoy
            .get_filter_state_bytes(crate::connection::TCP_END_BEFORE_KEY)
            .ok_or("agentio_proxy_tunnel_selection_missing")?;
        let uid = std::str::from_utf8(uid.as_slice())
            .map_err(|_| "agentio_proxy_tunnel_selection_invalid")?;
        let name = envoy
            .get_requested_server_name()
            .ok_or("agentio_proxy_tunnel_sni_missing")?;
        let name =
            std::str::from_utf8(name.as_slice()).map_err(|_| "agentio_proxy_tunnel_sni_invalid")?;
        if !crate::policy::valid_pattern(name) || name.contains('*') {
            return Err("agentio_proxy_tunnel_sni_invalid");
        }
        let (_, port) = envoy.get_local_address();
        let origin_port = u16::try_from(port)
            .ok()
            .filter(|p| *p != 0)
            .ok_or("agentio_proxy_tunnel_port_invalid")?;
        let selected = shared
            .policy()
            .map_err(|_| "agentio_proxy_tunnel_policy_invalid")?
            .sni_proxy(uid, name, origin_port)
            .ok_or("agentio_proxy_tunnel_selection_invalid")?;
        let host = selected.host.clone();
        let proxy_port = selected.port;
        self.tls_name = selected.require_tls.then(|| host.clone());
        self.origin = format!(
            "{}:{origin_port}",
            name.trim_end_matches('.').to_ascii_lowercase()
        );
        Ok((host, proxy_port))
    }
}

impl<N: EnvoyNetworkFilter> NetworkFilter<N> for Filter {
    fn on_new_connection(&mut self, envoy: &mut N) -> Status {
        if !self.settings.sni {
            return match self.prepare_tunnel(envoy) {
                Ok(address) => self.pin(envoy, vec![address]),
                Err(reason) => deny(envoy, reason),
            };
        }
        let (host, port) = match self.prepare_sni(envoy) {
            Ok(endpoint) => endpoint,
            Err(reason) => return deny(envoy, reason),
        };
        if let Ok(ip) = host.parse() {
            return self.pin(envoy, vec![SocketAddr::new(ip, port)]);
        }
        match self.dns.resolve(host, port, || {
            let scheduler = envoy.new_scheduler();
            move || scheduler.commit(0)
        }) {
            dns::Lookup::Ready(Ok(candidates)) => self.pin(envoy, candidates),
            dns::Lookup::Ready(Err(_)) => deny(envoy, "agentio_proxy_tunnel_dns_failed"),
            dns::Lookup::Pending(pending) => {
                self.pending = Some(pending);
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
    fn on_scheduled(&mut self, envoy: &mut N, _: u64) {
        let result = self
            .pending
            .take()
            .expect("pending proxy tunnel DNS")
            .finish();
        match result {
            Ok(candidates) => {
                if self.pin(envoy, candidates) == Status::Continue {
                    envoy.continue_reading();
                }
            }
            Err(_) => {
                deny(envoy, "agentio_proxy_tunnel_dns_failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_proxy_dynamic_modules_rust_sdk::{EnvoyBuffer, MockEnvoyNetworkFilter};

    #[test]
    fn sni_proxy_socket_is_subject_to_gateway_cidrs() {
        let policy = store::SharedPolicy::intern(br#"{"profiles":[
            {"uid":"first","tcpPolicy":{"rules":[{"name":"proxy-as-origin","match":[{"cidrs":["192.0.2.20/32"]}],"action":"TCP_ACTION_DENY"}]}},
            {"uid":"proxy","sniPolicy":{"rules":[{"match":{"sni":["origin.test"]},"action":"SNI_ACTION_PASSTHROUGH","proxyAddress":{"host":"192.0.2.20","port":8080}}]}}
        ]}"#)
        .unwrap();

        for deny_proxy in [false, true] {
            let denied_cidrs = if deny_proxy {
                vec!["192.0.2.20/32"]
            } else {
                Vec::new()
            };
            let settings = serde_json::json!({"sni": true, "denied_cidrs": denied_cidrs});
            let config =
                new_config::<MockEnvoyNetworkFilter>(settings.to_string().as_bytes()).unwrap();
            let hash = policy.hash().to_string();
            let mut envoy = MockEnvoyNetworkFilter::new();
            envoy
                .expect_get_filter_state_bytes()
                .returning(move |key| match key {
                    store::HASH_KEY => Some(EnvoyBuffer::new(hash.as_bytes())),
                    crate::connection::TCP_END_BEFORE_KEY => Some(EnvoyBuffer::new(b"proxy")),
                    _ => None,
                });
            envoy
                .expect_get_requested_server_name()
                .returning(|| Some(EnvoyBuffer::new(b"origin.test")));
            envoy
                .expect_get_local_address()
                .return_const(("203.0.113.10".into(), 443));
            let expected = if deny_proxy {
                envoy
                    .expect_close_with_details()
                    .withf(|_, reason| reason == "agentio_proxy_tunnel_ip_denied")
                    .once()
                    .return_const(());
                Status::StopIteration
            } else {
                envoy
                    .expect_set_filter_state_typed()
                    .withf(|key, value| key == destination::PIN_KEY && value == b"192.0.2.20:8080")
                    .once()
                    .return_const(true);
                envoy
                    .expect_set_filter_state_typed()
                    .withf(|key, _| key != destination::PIN_KEY)
                    .times(2)
                    .return_const(true);
                Status::Continue
            };
            let mut filter = config.new_network_filter(&mut envoy);
            assert_eq!(filter.on_new_connection(&mut envoy), expected);
        }
    }
}
