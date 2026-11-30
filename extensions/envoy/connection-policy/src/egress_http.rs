// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use crate::store;
use crate::{destination, dns, tcp::Prefix};
use envoy_proxy_dynamic_modules_rust_sdk::{
    EnvoyBuffer, EnvoyHttpFilter, EnvoyHttpFilterConfig, EnvoyHttpFilterScheduler, HttpFilter,
    HttpFilterConfig,
    abi::{
        envoy_dynamic_module_type_attribute_id::{DestinationAddress, DestinationPort},
        envoy_dynamic_module_type_on_http_filter_request_headers_status as Status,
    },
    envoy_log_error,
};
use serde::Deserialize;
use std::{
    cell::RefCell,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

pub const FILTER_NAME: &str = "envoy_agentio_egress_authorization";
const SNI_KEY: &[u8] = b"agentio.tls.outer_sni";
const ORIGINAL_KEY: &[u8] = b"envoy.filters.listener.original_dst.local_ip";
use crate::destination::{PIN_KEY, UPSTREAM_KEY};

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Mode {
    OriginalDst,
    DynamicForward,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    mode: Mode,
    #[serde(default)]
    dns: dns::Settings,
    #[serde(default)]
    denied_cidrs: Vec<Prefix>,
    // The generated configuration supplies the upstream transport's default port.
    #[serde(default = "default_port")]
    default_port: u16,
    #[serde(default)]
    proxy_control_cluster: String,
    #[serde(default)]
    proxy_trust_bundle: String,
    #[serde(default)]
    proxy_tls: serde_json::Value,
}
fn default_port() -> u16 {
    80
}

struct Config;
struct RouteConfig {
    settings: Settings,
    dns: Option<Arc<dns::Resolver>>,
}
struct Filter {
    route: RefCell<Option<Arc<RouteConfig>>>,
    resolution: RefCell<Option<dns::PendingResolution>>,
    grant: RefCell<Option<(u64, String)>>,
}

pub fn new_config<C: EnvoyHttpFilterConfig, H: EnvoyHttpFilter>(
    _: &mut C,
    bytes: &[u8],
) -> Option<Box<dyn HttpFilterConfig<H>>> {
    bytes
        .is_empty()
        .then(|| Box::new(Config) as Box<dyn HttpFilterConfig<H>>)
}

pub fn new_route_config(name: &str, bytes: &[u8]) -> Option<Box<dyn std::any::Any>> {
    if name != FILTER_NAME {
        return None;
    }
    let result = (|| -> Result<RouteConfig, String> {
        let settings: Settings = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if settings.default_port == 0 {
            return Err("default_port must be between 1 and 65535".into());
        }
        let dns = match settings.mode {
            Mode::OriginalDst => None,
            Mode::DynamicForward => Some(dns::Resolver::shared(&settings.dns)?),
        };
        Ok(RouteConfig { settings, dns })
    })();
    match result {
        Ok(config) => Some(Box::new(Arc::new(config))),
        Err(error) => {
            envoy_log_error!("invalid egress authorization route config: {}", error);
            None
        }
    }
}
impl<H: EnvoyHttpFilter> HttpFilterConfig<H> for Config {
    fn new_http_filter(&self, _: &mut H) -> Box<dyn HttpFilter<H>> {
        Box::new(Filter {
            route: RefCell::new(None),
            resolution: RefCell::new(None),
            grant: RefCell::new(None),
        })
    }
}

fn reject(envoy: &mut impl EnvoyHttpFilter, status: u32, reason: &str) -> Status {
    envoy.send_response(status, &[], None, Some(reason));
    Status::StopIteration
}

#[derive(Debug, PartialEq)]
enum Target {
    Address(SocketAddr),
    Hostname(String, u16),
}

// Embedded ports override the fallback, matching DFP's host normalization.
fn target(value: &str, fallback: u16) -> Result<Target, &'static str> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(Target::Address(SocketAddr::new(ip, fallback)));
    }
    if let Ok(addr) = value.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err("zero port");
        }
        return Ok(Target::Address(addr));
    }
    if let Some(ip) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| Target::Address(SocketAddr::new(ip.into(), fallback)))
            .map_err(|_| "invalid IPv6 address");
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or("invalid port")?,
        ),
        None => (value, fallback),
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-._".contains(&b))
    {
        return Err("invalid hostname");
    }
    Ok(Target::Hostname(host.into(), port))
}

// The same stream attributes supply the destination port to primary EPE.
fn observed_port(envoy: &impl EnvoyHttpFilter) -> Option<u16> {
    match envoy.get_attribute_int(DestinationPort) {
        None | Some(0) => {
            let value = envoy.get_attribute_string(DestinationAddress)?;
            let address = std::str::from_utf8(value.as_slice()).ok()?;
            if address.contains('%') {
                return None;
            }
            address
                .parse::<SocketAddr>()
                .ok()
                .map(|addr| addr.port())
                .filter(|port| *port != 0)
        }
        Some(port) => u16::try_from(port).ok(),
    }
}

fn proxy_target(value: &str, scheme: &str, observed_port: Option<u16>) -> Option<Target> {
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (host, explicit_port, bracketed) = if let Some(value) = value.strip_prefix('[') {
        let (host, suffix) = value.split_once(']')?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?)
        };
        (host, port, true)
    } else {
        let (host, port) = value
            .split_once(':')
            .map_or((value, None), |(host, port)| (host, Some(port)));
        (host.strip_suffix('.').unwrap_or(host), port, false)
    };
    let port = match explicit_port {
        Some(port) if port.bytes().all(|b| b.is_ascii_digit()) => {
            port.parse::<u16>().ok().filter(|port| *port != 0)?
        }
        Some(_) => return None,
        None => default_port,
    };
    let port = observed_port.unwrap_or(port);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if bracketed == ip.is_ipv6() {
            return Some(Target::Address(SocketAddr::new(ip.to_canonical(), port)));
        }
    }
    if bracketed
        || host.is_empty()
        || host.ends_with('.')
        || host
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-._".contains(&b))
    {
        return None;
    }
    Some(Target::Hostname(host.to_ascii_lowercase(), port))
}

impl Filter {
    fn proxy_guard(
        envoy: &mut impl EnvoyHttpFilter,
    ) -> Result<Option<store::SharedPolicy>, &'static str> {
        use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_metadata_source::Dynamic;
        // Standalone/legacy filters have no connection store. Generated native
        // gateways already require one at the authenticated CONNECT boundary.
        let Some(hash) = envoy.get_filter_state_bytes(store::HASH_KEY) else {
            return if envoy
                .get_metadata_string(Dynamic, "agentio.proxy", "decision")
                .is_some()
            {
                Err("agentio_proxy_policy_missing")
            } else {
                Ok(None)
            };
        };
        let shared = store::SharedPolicy::lookup(hash.as_slice())
            .ok_or("agentio_proxy_policy_unavailable")?;
        let policy = shared
            .policy()
            .map_err(|_| "agentio_proxy_policy_invalid")?;
        if !policy.proxy_managed() {
            return if envoy
                .get_metadata_string(Dynamic, "agentio.proxy", "decision")
                .is_some()
            {
                Err("agentio_proxy_policy_missing")
            } else {
                Ok(None)
            };
        }
        if envoy
            .get_request_header_value(":method")
            .is_some_and(|method| method.as_slice() == b"CONNECT")
        {
            return Err("agentio_proxy_client_tunnel_unsupported");
        }
        if envoy.get_metadata_bool(Dynamic, "agentio.proxy", "checked") != Some(true) {
            return Err("agentio_proxy_decision_missing");
        }
        Ok(Some(shared))
    }

    fn proxy_commit(
        &self,
        envoy: &mut impl EnvoyHttpFilter,
        route: &RouteConfig,
        shared: &store::SharedPolicy,
    ) -> Option<Status> {
        use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_metadata_source::Dynamic;
        let decision = envoy.get_metadata_string(Dynamic, "agentio.proxy", "decision")?;
        let prepare = (|| -> Result<(Vec<u8>, String), &'static str> {
            if route.settings.proxy_control_cluster.is_empty()
                || route.settings.proxy_trust_bundle.is_empty()
            {
                return Err("agentio_proxy_dataplane_unavailable");
            }
            let value: serde_json::Value = serde_json::from_slice(decision.as_slice())
                .map_err(|_| "agentio_proxy_decision_invalid")?;
            let header = |name: &str| -> Result<String, &'static str> {
                let value = envoy
                    .get_request_header_value(name)
                    .ok_or("agentio_proxy_binding_missing")?;
                String::from_utf8(value.as_slice().to_vec())
                    .map_err(|_| "agentio_proxy_binding_invalid")
            };
            let uid = envoy
                .get_filter_state_bytes(b"agentio.workload.uid")
                .ok_or("agentio_proxy_identity_missing")?;
            let uid = std::str::from_utf8(uid.as_slice())
                .map_err(|_| "agentio_proxy_identity_invalid")?;
            let method = header(":method")?;
            let scheme = header(":scheme")?;
            let path = header(":path")?;
            let authority = header(":authority")?;
            let authority = match proxy_target(&authority, &scheme, observed_port(envoy))
                .ok_or("agentio_proxy_binding_invalid")?
            {
                Target::Address(addr) => addr.to_string(),
                Target::Hostname(host, port) => format!("{host}:{port}"),
            };
            let binding = serde_json::json!({"workloadUID":uid,"scheme":scheme,"authority":authority,"method":method,"path":path});
            if value.get("binding") != Some(&binding) {
                return Err("agentio_proxy_binding_mismatch");
            }
            let proxy_address = value
                .get("proxyAddress")
                .and_then(serde_json::Value::as_str)
                .filter(|address| !address.contains('%'))
                .and_then(|address| address.parse::<SocketAddr>().ok())
                .filter(|address| address.port() != 0)
                .ok_or("agentio_proxy_address_invalid")?;
            if destination::select([proxy_address], &route.settings.denied_cidrs, |_| true)
                .is_none()
            {
                return Err("agentio_egress_denied");
            }
            let policy = shared
                .policy()
                .map_err(|_| "agentio_proxy_policy_invalid")?;
            let outlets: Vec<_> = policy
                .profiles
                .iter()
                .flat_map(|p| p.proxy_outlets.iter())
                .collect();
            let body = serde_json::to_vec(&serde_json::json!({
                "decision": value,
                "binding": binding,
                "outlets": outlets,
                "trustBundle": route.settings.proxy_trust_bundle,
                "tls": route.settings.proxy_tls,
            }))
            .map_err(|_| "agentio_proxy_decision_invalid")?;
            Ok((body, authority))
        })();
        let (body, authority) = match prepare {
            Ok(prepared) => prepared,
            Err("agentio_egress_denied") => {
                return Some(reject(envoy, 403, "agentio_egress_denied"));
            }
            Err(reason) => return Some(reject(envoy, 503, reason)),
        };
        // Internal HTTP contract on the gateway agent's private Unix socket.
        let (result, id) = envoy.send_http_callout(
            &route.settings.proxy_control_cluster,
            &[
                (":method", b"POST"),
                (":path", b"/grant"),
                ("host", b"agentio-private"),
                ("content-type", b"application/json"),
            ],
            Some(&body),
            3000,
        );
        use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_callout_init_result::Success;
        if result != Success {
            return Some(reject(envoy, 503, "agentio_proxy_commit_unavailable"));
        }
        self.grant.replace(Some((id, authority)));
        Some(Status::StopAllIterationAndWatermark)
    }

    fn authorize(
        envoy: &mut impl EnvoyHttpFilter,
        route: &RouteConfig,
        candidates: impl IntoIterator<Item = SocketAddr>,
    ) -> Status {
        let Some(selected) =
            destination::select(candidates, &route.settings.denied_cidrs, |_| true)
        else {
            return reject(envoy, 403, "agentio_egress_denied");
        };
        if !envoy.set_filter_state_typed(PIN_KEY, selected.to_string().as_bytes()) {
            return reject(envoy, 500, "agentio_egress_destination_write_failed");
        }
        Status::Continue
    }
}

impl RouteConfig {
    fn target(&self, envoy: &impl EnvoyHttpFilter) -> Result<Target, &'static str> {
        if self.dns.is_none() {
            let value = envoy
                .get_filter_state_typed(ORIGINAL_KEY)
                .ok_or("missing original destination")?;
            let addr: SocketAddr = std::str::from_utf8(value.as_slice())
                .map_err(|_| "invalid address")?
                .parse()
                .map_err(|_| "invalid address")?;
            if addr.port() == 0 {
                return Err("zero port");
            }
            return Ok(Target::Address(addr));
        }

        if let Some(value) = envoy.get_filter_state_bytes(UPSTREAM_KEY) {
            let addr: SocketAddr = std::str::from_utf8(value.as_slice())
                .map_err(|_| "invalid upstream address")?
                .parse()
                .map_err(|_| "invalid upstream address")?;
            if addr.port() == 0 {
                return Err("zero port");
            }
            return Ok(Target::Address(addr));
        }
        if envoy
            .get_request_header_value(":method")
            .is_some_and(|v| v.as_slice() == b"CONNECT")
        {
            let original = envoy
                .get_filter_state_typed(ORIGINAL_KEY)
                .ok_or("missing proxy address")?;
            let original: SocketAddr = std::str::from_utf8(original.as_slice())
                .map_err(|_| "invalid proxy address")?
                .parse()
                .map_err(|_| "invalid proxy address")?;
            let sni = envoy
                .get_filter_state_typed(SNI_KEY)
                .ok_or("missing proxy SNI")?;
            return target(
                std::str::from_utf8(sni.as_slice()).map_err(|_| "invalid proxy SNI")?,
                original.port(),
            );
        }
        let authority = envoy
            .get_request_header_value(":authority")
            .ok_or("missing authority")?;
        target(
            std::str::from_utf8(authority.as_slice()).map_err(|_| "invalid authority")?,
            self.settings.default_port,
        )
    }
}
impl<H: EnvoyHttpFilter> HttpFilter<H> for Filter {
    fn on_request_headers(&self, envoy: &mut H, _: bool) -> Status {
        let Some(route) = envoy.get_most_specific_route_config() else {
            return reject(envoy, 403, "agentio_egress_policy_missing");
        };
        let route = route
            .downcast_ref::<Arc<RouteConfig>>()
            .expect("egress route config type");
        match Self::proxy_guard(envoy) {
            Err(reason) => return reject(envoy, 503, reason),
            Ok(Some(shared)) => {
                if let Some(status) = self.proxy_commit(envoy, route, &shared) {
                    return status;
                }
            }
            Ok(None) => {}
        }
        let (host, port) = match route.target(envoy) {
            Ok(Target::Address(addr)) => return Self::authorize(envoy, route, [addr]),
            Ok(Target::Hostname(host, port)) => (host, port),
            Err(_) => return reject(envoy, 400, "agentio_egress_destination_invalid"),
        };
        match route
            .dns
            .as_ref()
            .expect("hostname requires dynamic forwarding")
            .resolve(host, port, || {
                let scheduler = envoy.new_scheduler();
                move || scheduler.commit(0)
            }) {
            dns::Lookup::Ready(Ok(candidates)) => Self::authorize(envoy, route, candidates),
            dns::Lookup::Ready(Err(_)) => reject(envoy, 503, "agentio_egress_dns_failed"),
            dns::Lookup::Pending(pending) => {
                // Retain the accepted RDS policy only while DNS is pending.
                self.route.replace(Some(route.clone()));
                self.resolution.replace(Some(pending));
                Status::StopAllIterationAndWatermark
            }
        }
    }
    fn on_http_callout_done(
        &self,
        envoy: &mut H,
        id: u64,
        result: envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_callout_result,
        headers: Option<&[(EnvoyBuffer, EnvoyBuffer)]>,
        body: Option<&[EnvoyBuffer]>,
    ) {
        use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_callout_result::Success;
        let Some((expected_id, authority)) = self.grant.borrow_mut().take() else {
            reject(envoy, 503, "agentio_proxy_commit_invalid");
            return;
        };
        if expected_id != id {
            reject(envoy, 503, "agentio_proxy_commit_invalid");
            return;
        }
        let ok = result == Success
            && headers.is_some_and(|h| {
                h.iter()
                    .any(|(k, v)| k.as_slice() == b":status" && v.as_slice() == b"200")
            });
        let ticket: Vec<u8> = body
            .unwrap_or_default()
            .iter()
            .flat_map(|b| b.as_slice().iter().copied())
            .collect();
        if !ok
            || ticket.len() < 16
            || ticket.len() > 128
            || !ticket.iter().all(u8::is_ascii_alphanumeric)
            || !envoy.set_request_header(":authority", authority.as_bytes())
            || !envoy.set_request_header("x-agentio-proxy-permit", &ticket)
        {
            reject(envoy, 503, "agentio_proxy_commit_rejected");
            return;
        }
        envoy.set_dynamic_metadata_string("agentio.proxy", "ready", "agentio.proxy.v1");
        envoy.clear_route_cache();
        envoy.continue_decoding();
    }

    fn on_scheduled(&self, envoy: &mut H, _: u64) {
        let result = self
            .resolution
            .borrow_mut()
            .take()
            .expect("DNS query scheduled")
            .finish();
        match result {
            Ok(candidates) => {
                let route = self
                    .route
                    .borrow_mut()
                    .take()
                    .expect("pending route config");
                if Self::authorize(envoy, &route, candidates) == Status::Continue {
                    envoy.continue_decoding();
                }
            }
            Err(_) => {
                reject(envoy, 503, "agentio_egress_dns_failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_proxy_dynamic_modules_rust_sdk::{EnvoyBuffer, MockEnvoyHttpFilter};

    #[test]
    fn selected_proxy_without_managed_snapshot_cannot_take_legacy_route() {
        let owner = store::SharedPolicy::intern(br#"{"profiles":[]}"#).unwrap();
        for hash in [None, Some(owner.hash().to_string())] {
            let mut envoy = MockEnvoyHttpFilter::new();
            envoy.expect_get_filter_state_bytes().returning(move |_| {
                hash.as_ref()
                    .map(|value| EnvoyBuffer::new(value.as_bytes()))
            });
            envoy
                .expect_get_metadata_string()
                .returning(|_, namespace, key| {
                    assert_eq!((namespace, key), ("agentio.proxy", "decision"));
                    Some(EnvoyBuffer::new(b"{}"))
                });
            assert!(matches!(
                Filter::proxy_guard(&mut envoy),
                Err("agentio_proxy_policy_missing")
            ));
        }
    }

    #[test]
    fn managed_http_requires_final_primary_epe_metadata_even_with_fail_open() {
        let owner =
            store::SharedPolicy::intern(br#"{"profiles":[{"uid":"proxy","proxyManaged":true}]}"#)
                .unwrap();
        let hash = owner.hash().to_string();
        for checked in [None, Some(false), Some(true)] {
            let mut envoy = MockEnvoyHttpFilter::new();
            let hash = hash.clone();
            envoy
                .expect_get_filter_state_bytes()
                .withf(|key| key == store::HASH_KEY)
                .returning(move |_| Some(EnvoyBuffer::new(hash.as_bytes())));
            envoy
                .expect_get_request_header_value()
                .returning(|_| Some(EnvoyBuffer::new(b"GET")));
            envoy.expect_get_metadata_bool().return_const(checked);
            if checked == Some(true) {
                envoy.expect_get_metadata_string().returning(|_, _, _| None);
            }
            assert_eq!(
                Filter::proxy_guard(&mut envoy).is_ok(),
                checked == Some(true)
            );
        }
    }

    #[test]
    fn selected_proxy_addresses_obey_mandatory_cidrs_before_grant() {
        let owner = store::SharedPolicy::intern(br#"{"profiles":[]}"#).unwrap();
        let route = new_route_config(
            FILTER_NAME,
            br#"{"mode":"ORIGINAL_DST","denied_cidrs":["127.0.0.0/8","::1/128","169.254.0.0/16","fe80::/10","0.0.0.0/32","::/128"],"proxy_control_cluster":"proxy","proxy_trust_bundle":"roots","proxy_tls":{"min_protocol_version":2}}"#,
        )
        .unwrap();
        let route = route.downcast_ref::<Arc<RouteConfig>>().unwrap();
        let filter = Filter {
            route: RefCell::new(None),
            resolution: RefCell::new(None),
            grant: RefCell::new(None),
        };
        for (path, address, status, reason) in [
            (
                "/other",
                "192.0.2.8:8080",
                503,
                "agentio_proxy_binding_mismatch",
            ),
            ("/", "", 503, "agentio_proxy_address_invalid"),
            ("/", "192.0.2.8:0", 503, "agentio_proxy_address_invalid"),
            (
                "/",
                "[fe80::1%eth0]:80",
                503,
                "agentio_proxy_address_invalid",
            ),
            ("/", "127.0.0.1:80", 403, "agentio_egress_denied"),
            ("/", "[::ffff:127.0.0.1]:80", 403, "agentio_egress_denied"),
            ("/", "192.0.2.8:8080", 0, ""),
        ] {
            let decision = serde_json::json!({
                "binding": {"workloadUID":"workload", "scheme":"http", "authority":"origin.example:80", "method":"GET", "path":"/"},
                "proxyAddress": address,
            })
            .to_string();
            let mut envoy = MockEnvoyHttpFilter::new();
            envoy
                .expect_get_metadata_string()
                .withf(|_, namespace, key| (namespace, key) == ("agentio.proxy", "decision"))
                .returning(move |_, _, _| Some(EnvoyBuffer::new(decision.as_bytes())));
            envoy
                .expect_get_filter_state_bytes()
                .withf(|key| key == b"agentio.workload.uid")
                .returning(|_| Some(EnvoyBuffer::new(b"workload")));
            envoy.expect_get_attribute_int().returning(|_| Some(80));
            envoy
                .expect_get_request_header_value()
                .returning(move |key| {
                    let value = match key {
                        ":method" => "GET",
                        ":scheme" => "http",
                        ":path" => path,
                        ":authority" => "origin.example:80",
                        _ => panic!("unexpected request header"),
                    };
                    Some(EnvoyBuffer::new(value.as_bytes()))
                });
            let expected = if status == 0 {
                use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_callout_init_result::Success;
                envoy
                    .expect_send_http_callout()
                    .withf(move |cluster, _, body, _| {
                        let value: serde_json::Value =
                            serde_json::from_slice(body.unwrap()).unwrap();
                        cluster == "proxy"
                            && value["decision"]["proxyAddress"] == address
                            && value["binding"]["authority"] == "origin.example:80"
                            && value["tls"]["min_protocol_version"] == 2
                    })
                    .times(1)
                    .return_const((Success, 1));
                Status::StopAllIterationAndWatermark
            } else {
                envoy
                    .expect_send_response()
                    .withf(move |code, _, _, detail| *code == status && *detail == Some(reason))
                    .times(1)
                    .return_const(());
                Status::StopIteration
            };
            assert_eq!(
                filter.proxy_commit(&mut envoy, route, &owner),
                Some(expected)
            );
        }
    }

    #[test]
    fn missing_route_policy_fails_closed() {
        let filter = Filter {
            route: RefCell::new(None),
            resolution: RefCell::new(None),
            grant: RefCell::new(None),
        };
        let mut envoy = MockEnvoyHttpFilter::new();
        envoy
            .expect_get_most_specific_route_config()
            .returning(|| None);
        envoy
            .expect_send_response()
            .withf(|code, _, _, detail| {
                *code == 403 && *detail == Some("agentio_egress_policy_missing")
            })
            .times(1)
            .return_const(());
        assert_eq!(
            filter.on_request_headers(&mut envoy, true),
            Status::StopIteration
        );
    }

    #[test]
    fn route_updates_do_not_mutate_existing_request_snapshots() {
        let allowed = new_route_config(
            FILTER_NAME,
            br#"{"mode":"DYNAMIC_FORWARD","dns":{"resolver":"route-update"}}"#,
        )
        .unwrap();
        let denied = new_route_config(
            FILTER_NAME,
            br#"{"mode":"DYNAMIC_FORWARD","dns":{"resolver":"route-update","max_hosts":128},"denied_cidrs":["127.0.0.0/8"]}"#,
        )
        .unwrap();
        let old = allowed.downcast_ref::<Arc<RouteConfig>>().unwrap().clone();
        let current = denied.downcast_ref::<Arc<RouteConfig>>().unwrap().clone();
        assert!(!Arc::ptr_eq(
            old.dns.as_ref().unwrap(),
            current.dns.as_ref().unwrap()
        ));
        let mut envoy = MockEnvoyHttpFilter::new();
        envoy
            .expect_set_filter_state_typed()
            .withf(|key, value| key == PIN_KEY && value == b"127.0.0.1:80")
            .times(1)
            .return_const(true);
        envoy
            .expect_send_response()
            .withf(|code, _, _, detail| *code == 403 && *detail == Some("agentio_egress_denied"))
            .times(1)
            .return_const(());
        assert_eq!(
            Filter::authorize(&mut envoy, &current, ["127.0.0.1:80".parse().unwrap()]),
            Status::StopIteration
        );
        assert_eq!(
            Filter::authorize(&mut envoy, &old, ["127.0.0.1:80".parse().unwrap()]),
            Status::Continue
        );
    }

    #[test]
    fn ready_requests_authorize_the_current_route_without_creating_a_scheduler() {
        let filter = Filter {
            route: RefCell::new(None),
            resolution: RefCell::new(None),
            grant: RefCell::new(None),
        };
        for authority in ["localhost:8080", "127.0.0.1:8080", "[::1]:8080"] {
            for denied in [true, false] {
                let cidrs = if denied {
                    r#", "denied_cidrs":["127.0.0.0/8", "::1/128"]"#
                } else {
                    ""
                };
                let config: Arc<dyn std::any::Any> = Arc::from(
                    new_route_config(
                        FILTER_NAME,
                        format!(r#"{{"mode":"DYNAMIC_FORWARD"{cidrs}}}"#).as_bytes(),
                    )
                    .unwrap(),
                );
                let mut envoy = MockEnvoyHttpFilter::new();
                envoy
                    .expect_get_most_specific_route_config()
                    .returning_st(move || Some(config.clone()));
                envoy.expect_get_filter_state_bytes().returning(|_| None);
                envoy.expect_get_metadata_string().returning(|_, _, _| None);
                envoy
                    .expect_get_request_header_value()
                    .returning(move |key| {
                        Some(EnvoyBuffer::new(if key == ":method" {
                            b"GET"
                        } else {
                            authority.as_bytes()
                        }))
                    });
                envoy.expect_new_scheduler().times(0);
                if denied {
                    envoy
                        .expect_send_response()
                        .withf(|code, _, _, detail| {
                            *code == 403 && *detail == Some("agentio_egress_denied")
                        })
                        .times(1)
                        .return_const(());
                } else {
                    envoy
                        .expect_set_filter_state_typed()
                        .withf(move |key, value| {
                            key == PIN_KEY
                                && value
                                    == if authority == "[::1]:8080" {
                                        b"[::1]:8080".as_slice()
                                    } else {
                                        b"127.0.0.1:8080".as_slice()
                                    }
                        })
                        .times(1)
                        .return_const(true);
                }
                assert_eq!(
                    filter.on_request_headers(&mut envoy, true),
                    if denied {
                        Status::StopIteration
                    } else {
                        Status::Continue
                    }
                );
                assert!(filter.route.borrow().is_none());
                assert!(filter.resolution.borrow().is_none());
            }
        }
    }

    #[test]
    fn explicit_endpoint_overrides_authority_and_default_port() {
        let mut envoy = MockEnvoyHttpFilter::new();
        envoy
            .expect_get_filter_state_bytes()
            .withf(|key| key == UPSTREAM_KEY)
            .returning(|_| Some(EnvoyBuffer::new(b"127.0.0.1:8443")));
        let route = new_route_config(FILTER_NAME, br#"{"mode":"DYNAMIC_FORWARD"}"#).unwrap();
        assert_eq!(
            route
                .downcast_ref::<Arc<RouteConfig>>()
                .unwrap()
                .target(&envoy),
            Ok(Target::Address("127.0.0.1:8443".parse().unwrap()))
        );
    }

    #[test]
    fn original_destination_mode_ignores_the_tunnel_target() {
        let mut envoy = MockEnvoyHttpFilter::new();
        envoy
            .expect_get_filter_state_typed()
            .withf(|key| key == ORIGINAL_KEY)
            .returning(|_| Some(EnvoyBuffer::new(b"192.0.2.1:8443")));
        let route = new_route_config(FILTER_NAME, br#"{"mode":"ORIGINAL_DST"}"#).unwrap();
        assert_eq!(
            route
                .downcast_ref::<Arc<RouteConfig>>()
                .unwrap()
                .target(&envoy),
            Ok(Target::Address("192.0.2.1:8443".parse().unwrap()))
        );
    }

    #[test]
    fn connect_uses_outer_proxy_name_and_original_port() {
        let mut envoy = MockEnvoyHttpFilter::new();
        envoy
            .expect_get_filter_state_bytes()
            .withf(|key| key == UPSTREAM_KEY)
            .returning(|_| None);
        envoy
            .expect_get_filter_state_typed()
            .returning(|key| match key {
                ORIGINAL_KEY => Some(EnvoyBuffer::new(b"192.0.2.1:8443")),
                SNI_KEY => Some(EnvoyBuffer::new(b"proxy.test")),
                _ => panic!("unexpected filter state"),
            });
        envoy
            .expect_get_request_header_value()
            .withf(|key| key == ":method")
            .returning(|_| Some(EnvoyBuffer::new(b"CONNECT")));
        let route = new_route_config(FILTER_NAME, br#"{"mode":"DYNAMIC_FORWARD"}"#).unwrap();
        assert_eq!(
            route
                .downcast_ref::<Arc<RouteConfig>>()
                .unwrap()
                .target(&envoy),
            Ok(Target::Hostname("proxy.test".into(), 8443))
        );
    }

    #[test]
    fn invalid_route_configuration_is_rejected() {
        for value in [
            br#"{"mode":"TYPO"}"#.as_slice(),
            br#"{"mode":"DYNAMIC_FORWARD","default_port":0}"#,
            br#"{"mode":"ORIGINAL_DST","denied_cidrs":["bad"]}"#,
        ] {
            assert!(new_route_config(FILTER_NAME, value).is_none());
        }
    }

    #[test]
    fn parses_authorities_and_override_endpoints() {
        for (input, host, port) in [
            ("example.test", "example.test", 443),
            ("example.test:8080", "example.test", 8080),
            ("[2001:db8::1]:8443", "2001:db8::1", 8443),
            ("[::1]", "::1", 443),
            ("192.0.2.1:8080", "192.0.2.1", 8080),
            ("192.0.2.1", "192.0.2.1", 443),
        ] {
            let expected = match host.parse::<IpAddr>() {
                Ok(ip) => Target::Address(SocketAddr::new(ip, port)),
                Err(_) => Target::Hostname(host.into(), port),
            };
            assert_eq!(target(input, 443), Ok(expected));
        }
        for invalid in [
            "",
            "example.test:0",
            "example.test:65536",
            "example.test:abc",
            "http://example.test",
            "user@example.test",
            "[::1]:0",
            "example.test/path",
        ] {
            assert!(target(invalid, 80).is_err(), "{invalid}");
        }
    }

    #[test]
    fn proxy_authority_uses_stream_destination_then_wire_port_then_scheme() {
        let mut envoy = MockEnvoyHttpFilter::new();
        envoy
            .expect_get_attribute_int()
            .withf(|id| *id == DestinationPort)
            .return_const(Some(8443));
        let observed = observed_port(&envoy);
        assert_eq!(observed, Some(8443));
        for (authority, scheme, port, expected) in [
            (
                "TARGET.Invalid.:9443",
                "https",
                observed,
                "target.invalid:8443",
            ),
            ("target.invalid:08443", "http", None, "target.invalid:8443"),
            ("target.invalid", "http", None, "target.invalid:80"),
            ("target.invalid", "https", None, "target.invalid:443"),
            (
                "[2001:0DB8:0:0:0:0:0:1]:9443",
                "https",
                observed,
                "[2001:db8::1]:8443",
            ),
            ("[::ffff:192.0.2.1]", "http", None, "192.0.2.1:80"),
        ] {
            let actual = match proxy_target(authority, scheme, port).unwrap() {
                Target::Address(address) => address.to_string(),
                Target::Hostname(host, port) => format!("{host}:{port}"),
            };
            assert_eq!(actual, expected);
        }
        for authority in [
            "target.invalid:0",
            "target.invalid:+80",
            "target.invalid:9443/path",
            "user@target.invalid",
            "[::1%1]",
        ] {
            assert!(
                proxy_target(authority, "http", observed).is_none(),
                "{authority}"
            );
        }
    }

    #[test]
    fn successful_grant_writes_verified_authority_and_routes() {
        use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_callout_result::Success;
        let filter = Filter {
            route: RefCell::new(None),
            resolution: RefCell::new(None),
            grant: RefCell::new(Some((42, "target.invalid:8443".into()))),
        };
        let mut envoy = MockEnvoyHttpFilter::new();
        envoy
            .expect_set_request_header()
            .withf(|key, value| key == ":authority" && value == b"target.invalid:8443")
            .once()
            .return_const(true);
        envoy
            .expect_set_request_header()
            .withf(|key, value| key == "x-agentio-proxy-permit" && value == b"trustedgrant1234567")
            .once()
            .return_const(true);
        envoy
            .expect_set_dynamic_metadata_string()
            .withf(|namespace, key, value| {
                (namespace, key, value) == ("agentio.proxy", "ready", "agentio.proxy.v1")
            })
            .once()
            .return_const(());
        envoy.expect_clear_route_cache().once().return_const(());
        envoy.expect_continue_decoding().once().return_const(());
        filter.on_http_callout_done(
            &mut envoy,
            42,
            Success,
            Some(&[(EnvoyBuffer::new(b":status"), EnvoyBuffer::new(b"200"))]),
            Some(&[EnvoyBuffer::new(b"trustedgrant1234567")]),
        );
        assert!(filter.grant.borrow().is_none());
    }
}
