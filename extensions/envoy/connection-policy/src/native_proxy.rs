// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

//! The internal listener accepts only state emitted by the final HTTP verifier.
//! The SNI listener instead resolves the selected trusted proxy and checks the
//! applicable connection policy before setting the physical socket and CONNECT.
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

pub const FILTER_NAME: &str = "envoy_agentio_native_proxy";
pub const STATE_KEY: &[u8] = b"agentio.proxy.native.authorized";
pub const AUTHORITY_KEY: &[u8] = b"envoy.string";
pub const PLAIN_CLUSTER: &str = "agentio.proxy.native.connect.http";
pub const TLS_CLUSTER: &str = "agentio.proxy.native.connect.https";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tunnel {
    pub origin_authority: String,
    pub proxy_url: String,
    pub proxy_address: SocketAddr,
    pub proxy_trust: String,
    pub origin_trust: String,
    pub tls: serde_json::Value,
}

impl Tunnel {
    fn verify(&self, settings: &Settings) -> Result<proxy::Endpoint, &'static str> {
        if self.proxy_trust != settings.proxy_trust
            || self.origin_trust != settings.origin_trust
            || self.tls != settings.tls
        {
            return Err("agentio_native_proxy_trust_changed");
        }
        crate::egress_http::tunnel_origin_host(&self.origin_authority)
            .ok_or("agentio_native_proxy_authority_invalid")?;
        proxy::verify_endpoint(&self.proxy_url, self.proxy_address)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    sni: bool,
    #[serde(default)]
    dns: dns::Settings,
    #[serde(default)]
    denied_cidrs: Vec<Prefix>,
    proxy_trust: String,
    origin_trust: String,
    #[serde(default)]
    tls: serde_json::Value,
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
    policy: Option<store::TcpPolicyView>,
    endpoint: Option<proxy::Endpoint>,
    origin: String,
    pending: Option<dns::PendingResolution>,
    permitted: bool,
}
impl<N: EnvoyNetworkFilter> NetworkFilterConfig<N> for Config {
    fn new_network_filter(&self, _: &mut N) -> Box<dyn NetworkFilter<N>> {
        Box::new(Filter {
            settings: self.settings.clone(),
            dns: self.dns.clone(),
            policy: None,
            endpoint: None,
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
        let Some(address) = destination::select(candidates, &self.settings.denied_cidrs, |a| {
            self.policy.as_ref().is_none_or(|p| p.permits(a))
        }) else {
            return deny(envoy, "agentio_native_proxy_ip_denied");
        };
        let endpoint = self.endpoint.as_ref().expect("prepared endpoint");
        if endpoint.tls && self.settings.proxy_trust.is_empty() {
            return deny(envoy, "agentio_native_proxy_trust_missing");
        }
        // TCP proxy's CONNECT hostname comes from a typed string object, never
        // from the application headers. Cluster choice is also typed state.
        if !envoy.set_filter_state_typed(destination::PIN_KEY, address.to_string().as_bytes())
            || !envoy.set_filter_state_typed(AUTHORITY_KEY, self.origin.as_bytes())
            || !envoy.set_filter_state_typed(
                b"envoy.tcp_proxy.cluster",
                if endpoint.tls {
                    TLS_CLUSTER.as_bytes()
                } else {
                    PLAIN_CLUSTER.as_bytes()
                },
            )
        {
            return deny(envoy, "agentio_native_proxy_state_failed");
        }
        if endpoint.tls
            && !proxy::set_tls_identity(&endpoint.host, |key, value| {
                envoy.set_filter_state_typed(key, value)
            })
        {
            return deny(envoy, "agentio_native_proxy_tls_state_failed");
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
            .ok_or("agentio_native_proxy_state_missing")?;
        let tunnel: Tunnel = serde_json::from_slice(state.as_slice())
            .map_err(|_| "agentio_native_proxy_state_invalid")?;
        let endpoint = tunnel.verify(&self.settings)?;
        self.origin = tunnel.origin_authority;
        self.endpoint = Some(endpoint);
        Ok(tunnel.proxy_address)
    }
    fn prepare_sni(&mut self, envoy: &mut impl EnvoyNetworkFilter) -> Result<(), &'static str> {
        let hash = envoy
            .get_filter_state_bytes(store::HASH_KEY)
            .ok_or("agentio_native_proxy_policy_missing")?;
        let shared = store::SharedPolicy::lookup(hash.as_slice())
            .ok_or("agentio_native_proxy_policy_missing")?;
        let uid = envoy
            .get_filter_state_bytes(crate::connection::TCP_END_BEFORE_KEY)
            .ok_or("agentio_native_proxy_selection_missing")?;
        let uid = std::str::from_utf8(uid.as_slice())
            .map_err(|_| "agentio_native_proxy_selection_invalid")?;
        let name = envoy
            .get_requested_server_name()
            .ok_or("agentio_native_proxy_sni_missing")?;
        let name =
            std::str::from_utf8(name.as_slice()).map_err(|_| "agentio_native_proxy_sni_invalid")?;
        if !crate::policy::valid_pattern(name) || name.contains('*') {
            return Err("agentio_native_proxy_sni_invalid");
        }
        let (_, port) = envoy.get_local_address();
        let port = u16::try_from(port)
            .ok()
            .filter(|p| *p != 0)
            .ok_or("agentio_native_proxy_port_invalid")?;
        let selected = shared
            .policy()
            .map_err(|_| "agentio_native_proxy_policy_invalid")?
            .sni_proxy(uid, name, port)
            .ok_or("agentio_native_proxy_selection_invalid")?;
        self.endpoint = Some(proxy::Endpoint {
            host: selected.host.clone(),
            port: selected.port,
            tls: selected.require_tls,
        });
        self.origin = format!("{}:{port}", name.trim_end_matches('.').to_ascii_lowercase());
        self.policy = Some(
            shared
                .tcp_view(Some(uid.as_bytes()))
                .map_err(|_| "agentio_native_proxy_policy_invalid")?,
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_checks_authority_endpoint_and_current_trust() {
        let settings: Settings =
            serde_json::from_str(r#"{"sni":false,"proxy_trust":"proxy","origin_trust":"origin"}"#)
                .unwrap();
        let mut tunnel = Tunnel {
            origin_authority: "[2001:db8::1]:9443".into(),
            proxy_url: "https://proxy.test:8443".into(),
            proxy_address: "192.0.2.9:8443".parse().unwrap(),
            proxy_trust: "proxy".into(),
            origin_trust: "origin".into(),
            tls: serde_json::Value::Null,
        };
        assert!(tunnel.verify(&settings).is_ok());
        for authority in [
            "origin.test",
            "origin.test:0",
            "origin.test:443/path",
            "origin.test\r\n:443",
        ] {
            tunnel.origin_authority = authority.into();
            assert_eq!(
                tunnel.verify(&settings),
                Err("agentio_native_proxy_authority_invalid")
            );
        }
        tunnel.origin_authority = "origin.test:9443".into();
        tunnel.proxy_address.set_port(443);
        assert_eq!(
            tunnel.verify(&settings),
            Err("agentio_proxy_address_invalid")
        );
        tunnel.proxy_address.set_port(8443);
        tunnel.origin_trust = "changed".into();
        assert_eq!(
            tunnel.verify(&settings),
            Err("agentio_native_proxy_trust_changed")
        );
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
        if let Err(reason) = self.prepare_sni(envoy) {
            return deny(envoy, reason);
        }
        let endpoint = self.endpoint.as_ref().unwrap();
        if let Ok(ip) = endpoint.host.parse() {
            return self.pin(envoy, vec![SocketAddr::new(ip, endpoint.port)]);
        }
        match self.dns.resolve(endpoint.host.clone(), endpoint.port, || {
            let scheduler = envoy.new_scheduler();
            move || scheduler.commit(0)
        }) {
            dns::Lookup::Ready(Ok(candidates)) => self.pin(envoy, candidates),
            dns::Lookup::Ready(Err(_)) => deny(envoy, "agentio_native_proxy_dns_failed"),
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
            .expect("pending native proxy DNS")
            .finish();
        match result {
            Ok(candidates) => {
                if self.pin(envoy, candidates) == Status::Continue {
                    envoy.continue_reading();
                }
            }
            Err(_) => {
                deny(envoy, "agentio_native_proxy_dns_failed");
            }
        }
    }
}
