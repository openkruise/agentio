// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

mod connection;
mod destination;
mod dns;
mod egress_http;
mod http;
mod lifecycle;
mod network;
mod policy;
mod store;
mod tcp;

use envoy_proxy_dynamic_modules_rust_sdk::{
    EnvoyListenerFilter, EnvoyListenerFilterConfig, ListenerFilter, ListenerFilterConfig,
    abi::envoy_dynamic_module_type_on_listener_filter_status as Status, declare_all_init_functions,
    envoy_log_debug, envoy_log_error,
};
use policy::Action;
use std::sync::Arc;

const FILTER_NAME: &str = "envoy_agentio_sni_policy";
const ACTION_KEY: &[u8] = b"agentio.tls.action";
const DENIAL_REASON_KEY: &[u8] = b"agentio.egress.denial_reason";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    policy_enabled: bool,
    #[serde(default)]
    include_hosts: Vec<String>,
    #[serde(default)]
    exclude_hosts: Vec<String>,
}

#[derive(Clone)]
struct Filter {
    hosts: Arc<policy::GatewayHosts>,
}

impl<ELF: EnvoyListenerFilter> ListenerFilterConfig<ELF> for Filter {
    fn new_listener_filter(&self, _: &mut ELF) -> Box<dyn ListenerFilter<ELF>> {
        Box::new(self.clone())
    }
}

fn decide(envoy: &mut impl EnvoyListenerFilter, config: &Filter) -> Result<Action, &'static str> {
    match envoy
        .get_detected_transport_protocol()
        .as_ref()
        .map(|b| b.as_slice())
    {
        None | Some(b"raw_buffer") => return Ok(Action::Cleartext),
        Some(b"tls") => {}
        _ => return Err("connection_protocol_unsupported"),
    }
    let sni = envoy.get_requested_server_name();
    let name = match sni
        .as_ref()
        .map(|b| std::str::from_utf8(b.as_slice()))
        .transpose()
    {
        Ok(Some(name)) if !name.is_empty() => name,
        Ok(_) => return Err("sni_missing"),
        Err(_) => return Err("sni_invalid"),
    };
    if name.contains('*') || !policy::valid_pattern(name) {
        return Err("sni_invalid");
    }
    if !config.hosts.dynamic {
        return Ok(config.hosts.select(name));
    }
    let Some(bytes) = envoy.get_filter_state_bytes(store::HASH_KEY) else {
        return Err("connection_policy_missing");
    };
    let Some(shared) = store::SharedPolicy::lookup(bytes.as_slice()) else {
        return Err("connection_policy_unavailable");
    };
    let policy = match shared.policy() {
        Ok(policy) => policy,
        Err(error) => {
            envoy_log_debug!("invalid connection policy: {}", error);
            return Err("connection_policy_invalid");
        }
    };
    let Some((ip, port)) = envoy.get_local_address() else {
        return Err("connection_destination_invalid");
    };
    let target = match ip
        .parse::<std::net::IpAddr>()
        .ok()
        .zip(u16::try_from(port).ok())
    {
        Some((ip, port)) if port > 0 => std::net::SocketAddr::new(ip.to_canonical(), port),
        _ => return Err("connection_destination_invalid"),
    };
    let Some((uid, rule)) = policy.evaluate_sni(Some(name), target)? else {
        return Ok(Action::Fallthrough);
    };
    // A gateway exclusion changes only termination and retains the full TCP chain.
    if rule.action == Action::Terminate {
        return Ok(config.hosts.select(name));
    }
    if let Some(proxy) = &rule.proxy {
        let origin = format!(
            "{}:{}",
            name.trim_end_matches('.').to_ascii_lowercase(),
            target.port()
        );
        prepare_proxy(envoy, proxy, &origin)?;
        return Ok(Action::ProxyPassthrough);
    }
    if rule.action == Action::Passthrough
        && !envoy.set_filter_state_bytes(connection::TCP_END_BEFORE_KEY, uid.as_bytes())
    {
        return Err("tcp_policy_range_write_failed");
    }
    Ok(rule.action)
}

const PROXY_ENDPOINT_KEY: &[u8] = b"agentio.proxy.endpoint";
const PROXY_CONNECT_AUTHORITY_KEY: &[u8] = b"agentio.proxy.connect_authority";

fn prepare_proxy(
    envoy: &mut impl EnvoyListenerFilter,
    proxy: &policy::ProxyAddress,
    origin: &str,
) -> Result<(), &'static str> {
    let ip = proxy.host.parse::<std::net::IpAddr>().ok();
    let endpoint = match ip {
        Some(ip) => std::net::SocketAddr::new(ip, proxy.port).to_string(),
        None => format!("{}:{}", proxy.host, proxy.port),
    };
    if !envoy.set_filter_state_bytes(PROXY_ENDPOINT_KEY, endpoint.as_bytes())
        || !envoy.set_filter_state_bytes(PROXY_CONNECT_AUTHORITY_KEY, origin.as_bytes())
        || (proxy.require_tls
            && !envoy.set_filter_state_typed(b"envoy.tcp_proxy.cluster", b"agentio.proxy.https"))
    {
        return Err("proxy_tunnel_state_failed");
    }
    if proxy.require_tls {
        let sni = if ip.is_some() { "" } else { &proxy.host };
        if !envoy.set_filter_state_typed(b"envoy.network.upstream_server_name", sni.as_bytes())
            || !envoy.set_filter_state_typed(
                b"envoy.network.upstream_subject_alt_names",
                proxy.host.as_bytes(),
            )
        {
            return Err("proxy_tunnel_tls_state_failed");
        }
    }
    Ok(())
}

impl<ELF: EnvoyListenerFilter> ListenerFilter<ELF> for Filter {
    fn on_accept(&mut self, envoy: &mut ELF) -> Status {
        // The old CONNECT action capture must be removed on this path. The SDK
        // setter does not report attempts to overwrite a read-only state object.
        if envoy.get_filter_state_bytes(ACTION_KEY).is_some() {
            envoy.close_socket(Some("agentio_sni_action_already_set"));
            return Status::StopIteration;
        }
        // Runs once, after Envoy's inspectors. No buffering or ClientHello parser.
        let action = match decide(envoy, self) {
            Ok(action) => action,
            Err(reason) => {
                if !envoy.set_filter_state_bytes(DENIAL_REASON_KEY, reason.as_bytes()) {
                    envoy.close_socket(Some("agentio_denial_reason_write_failed"));
                    return Status::StopIteration;
                }
                Action::Deny
            }
        };
        if !envoy.set_filter_state_bytes(ACTION_KEY, action.as_bytes()) {
            envoy.close_socket(Some("agentio_sni_action_write_failed"));
            return Status::StopIteration;
        }
        Status::Continue
    }
}

declare_all_init_functions!(init, bootstrap: lifecycle::new_config, http: http::new_config, http_per_route: egress_http::new_route_config, listener: new_config, network: network::new_config);

fn init() -> bool {
    true
}

fn new_config<EC: EnvoyListenerFilterConfig, ELF: EnvoyListenerFilter>(
    _: &mut EC,
    name: &str,
    config: &[u8],
) -> Option<Box<dyn ListenerFilterConfig<ELF>>> {
    if name != FILTER_NAME {
        return None;
    }
    if config.is_empty() {
        return Some(Box::new(Filter {
            hosts: Arc::new(policy::GatewayHosts::new(Vec::new(), Vec::new(), true)),
        }));
    }
    match serde_json::from_slice::<Config>(config) {
        Ok(config) => Some(Box::new(Filter {
            hosts: Arc::new(policy::GatewayHosts::new(
                config.include_hosts,
                config.exclude_hosts,
                config.policy_enabled,
            )),
        })),
        Err(error) => {
            envoy_log_error!("invalid SNI listener filter config: {}", error);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_proxy_dynamic_modules_rust_sdk::{
        EnvoyBuffer, MockEnvoyListenerFilter, MockEnvoyListenerFilterConfig,
    };

    const PROXY_POLICY: &[u8] = br#"{
        "profiles": [{
            "uid": "profile",
            "sniPolicy": {"rules": [
                {
                    "match": {"sni": ["origin.test"], "ports": [8443]},
                    "action": "SNI_ACTION_PASSTHROUGH",
                    "proxyAddress": {"host": "proxy.test", "port": 443, "requireTls": false}
                },
                {
                    "match": {"sni": ["direct.test"]},
                    "action": "SNI_ACTION_TLS_TERMINATION"
                }
            ]}
        }]
    }"#;

    #[test]
    fn tls_proxy_publishes_a_verified_peer_and_an_explicit_cluster() {
        for (host, endpoint, sni) in [
            ("proxy.test", "proxy.test:8443", "proxy.test"),
            ("2001:db8::1", "[2001:db8::1]:8443", ""),
        ] {
            let mut envoy = MockEnvoyListenerFilter::new();
            envoy
                .expect_set_filter_state_bytes()
                .withf(move |key, value| key == PROXY_ENDPOINT_KEY && value == endpoint.as_bytes())
                .once()
                .return_const(true);
            envoy
                .expect_set_filter_state_bytes()
                .withf(|k, v| k == b"agentio.proxy.connect_authority" && v == b"origin.test:9443")
                .once()
                .return_const(true);
            for (key, value) in [
                ("envoy.tcp_proxy.cluster", "agentio.proxy.https"),
                ("envoy.network.upstream_server_name", sni),
                ("envoy.network.upstream_subject_alt_names", host),
            ] {
                envoy
                    .expect_set_filter_state_typed()
                    .withf(move |k, v| k == key.as_bytes() && v == value.as_bytes())
                    .once()
                    .return_const(true);
            }
            assert_eq!(
                prepare_proxy(
                    &mut envoy,
                    &policy::ProxyAddress {
                        host: host.into(),
                        port: 8443,
                        require_tls: true
                    },
                    "origin.test:9443"
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn sni_proxy_publishes_selected_endpoint_and_tunnel() {
        let owner = store::SharedPolicy::intern(PROXY_POLICY).unwrap();
        let mut envoy = MockEnvoyListenerFilter::new();
        envoy
            .expect_get_detected_transport_protocol()
            .returning(|| Some(EnvoyBuffer::new(b"tls")));
        envoy
            .expect_get_requested_server_name()
            .returning(|| Some(EnvoyBuffer::new(b"origin.test")));
        let hash = owner.hash().to_string();
        envoy
            .expect_get_filter_state_bytes()
            .returning(move |_| Some(EnvoyBuffer::new(hash.as_bytes())));
        envoy
            .expect_get_local_address()
            .returning(|| Some(("192.0.2.10".into(), 8443)));
        envoy
            .expect_set_filter_state_bytes()
            .withf(|k, v| k == PROXY_ENDPOINT_KEY && v == b"proxy.test:443")
            .once()
            .return_const(true);
        envoy
            .expect_set_filter_state_bytes()
            .withf(|k, v| k == PROXY_CONNECT_AUTHORITY_KEY && v == b"origin.test:8443")
            .once()
            .return_const(true);
        assert_eq!(
            decide(&mut envoy, &filter(true)),
            Ok(Action::ProxyPassthrough)
        );
    }

    const POLICY: &[u8] = br#"{"profiles":[{"uid":"profile","sniPolicy":{"rules":[{"match":{"sni":["*.example.com"]},"action":"SNI_ACTION_TLS_TERMINATION"}]}}]}"#;

    fn filter(dynamic: bool) -> Filter {
        Filter {
            hosts: Arc::new(policy::GatewayHosts::new(Vec::new(), Vec::new(), dynamic)),
        }
    }

    fn tls_filter(
        policy: Option<&'static [u8]>,
        sni: Option<&'static [u8]>,
    ) -> MockEnvoyListenerFilter {
        let shared = policy.map(|p| {
            let owner = store::SharedPolicy::intern(p).unwrap();
            let hash = owner.hash().to_string();
            (owner, hash)
        });
        let mut envoy = MockEnvoyListenerFilter::new();
        envoy
            .expect_get_filter_state_bytes()
            .withf(|key| key == ACTION_KEY)
            .times(1)
            .returning(|_| None);
        envoy
            .expect_get_detected_transport_protocol()
            .returning(|| Some(EnvoyBuffer::new(b"tls")));
        envoy
            .expect_get_filter_state_bytes()
            .withf(|key| key == store::HASH_KEY)
            .returning_st(move |_| {
                shared
                    .as_ref()
                    .map(|(_, hash)| EnvoyBuffer::new(hash.as_bytes()))
            });
        envoy
            .expect_get_requested_server_name()
            .returning(move || sni.map(EnvoyBuffer::new));
        envoy
            .expect_get_local_address()
            .returning(|| Some(("192.0.2.1".into(), 8443)));
        envoy
    }

    #[test]
    fn callback_uses_inspector_sni_and_canonical_policy() {
        for (policy, name, want) in [
            (
                Some(POLICY),
                Some(b"A.B.EXAMPLE.COM.".as_slice()),
                Action::Terminate,
            ),
            (
                Some(POLICY),
                Some(b"example.org".as_slice()),
                Action::Fallthrough,
            ),
            (
                Some(br#"{"profiles":[{"uid":"profile","sniPolicy":{"rules":[]}}]}"#.as_slice()),
                Some(b"api.example.com".as_slice()),
                Action::Fallthrough,
            ),
            (
                Some(br#"{"profiles":[{"uid":"profile","sniPolicy":{"rules":[{"match":{"sni":["*"],"ports":[8443]},"action":"SNI_ACTION_DENY"}]}}]}"#.as_slice()),
                Some(b"api.example.com".as_slice()),
                Action::Deny,
            ),
            (
                Some(br#"{"profiles":[{"uid":"profile","sniPolicy":{"rules":[{"match":{"sni":["*"],"ports":[443]},"action":"SNI_ACTION_DENY"}]}}]}"#.as_slice()),
                Some(b"api.example.com".as_slice()),
                Action::Fallthrough,
            ),
            (
                Some(br#"{"profiles":[]}"#.as_slice()),
                Some(b"api.example.com".as_slice()),
                Action::Fallthrough,
            ),
            (
                Some(br#"{"rules":[]}"#.as_slice()),
                Some(b"api.example.com".as_slice()),
                Action::Deny,
            ),
        ] {
            let mut envoy = tls_filter(policy, name);
            if want == Action::Deny {
                envoy
                    .expect_set_filter_state_bytes()
                    .withf(|key, _| key == DENIAL_REASON_KEY)
                    .times(1)
                    .return_const(true);
            }
            envoy
                .expect_set_filter_state_bytes()
                .withf(move |k, v| k == ACTION_KEY && v == want.as_bytes())
                .times(1)
                .return_const(true);
            assert_eq!(filter(true).on_accept(&mut envoy), Status::Continue);
            // Data callbacks never reread policy or rewrite the action.
            assert_eq!(filter(true).on_data(&mut envoy, 10), Status::Continue);
        }
    }

    #[test]
    fn invalid_sni_denies_before_reading_any_policy() {
        for policy_enabled in [false, true] {
            for name in [
                None,
                Some(b"".as_slice()),
                Some(b"api.example.com:443".as_slice()),
                Some(b"*.example.com".as_slice()),
                Some(b"a..example".as_slice()),
                Some(b"-api.example".as_slice()),
                Some(b"api_.example".as_slice()),
                Some(b"api.example/path".as_slice()),
                Some(b"\xff.test".as_slice()),
            ] {
                let mut envoy = MockEnvoyListenerFilter::new();
                envoy
                    .expect_get_filter_state_bytes()
                    .withf(|key| key == ACTION_KEY)
                    .times(1)
                    .returning(|_| None);
                envoy
                    .expect_get_detected_transport_protocol()
                    .returning(|| Some(EnvoyBuffer::new(b"tls")));
                envoy
                    .expect_get_requested_server_name()
                    .returning(move || name.map(EnvoyBuffer::new));
                let reason = if name.is_none_or(|name| name.is_empty()) {
                    "sni_missing"
                } else {
                    "sni_invalid"
                };
                envoy
                    .expect_set_filter_state_bytes()
                    .withf(move |key, value| key == DENIAL_REASON_KEY && value == reason.as_bytes())
                    .times(1)
                    .return_const(true);
                envoy
                    .expect_set_filter_state_bytes()
                    .withf(|key, value| key == ACTION_KEY && value == b"deny")
                    .times(1)
                    .return_const(true);
                assert_eq!(
                    filter(policy_enabled).on_accept(&mut envoy),
                    Status::Continue
                );
            }
        }
    }

    #[test]
    fn static_hosts_keep_envoy_specificity_and_exclusion_ties() {
        let hosts = policy::GatewayHosts::new(
            [
                "*.example.com",
                "specific.overlap.example.com",
                "same.test",
                "api.*",
                "*",
            ]
            .map(String::from)
            .into(),
            [
                "*.overlap.example.com",
                "SAME.TEST",
                "blocked.example.com",
                "other.*",
                "*",
            ]
            .map(String::from)
            .into(),
            false,
        );
        for (name, expected) in [
            ("same.test", Action::Passthrough),
            ("api.test", Action::Terminate),
            ("OTHER.TEST", Action::Passthrough),
            ("a.b.example.com", Action::Terminate),
            ("blocked.example.com", Action::Passthrough),
            ("A.B.OVERLAP.EXAMPLE.COM", Action::Passthrough),
            ("specific.overlap.example.com", Action::Terminate),
            ("example.com", Action::Passthrough),
        ] {
            assert_eq!(hosts.select(name), expected, "{name}");
        }
    }

    #[test]
    fn static_hosts_ignore_policy_and_dynamic_exclusions_prevent_termination() {
        const DENY: &[u8] = br#"{"profiles":[{"uid":"p","sniPolicy":{"rules":[
            {"match":{"sni":["*"]},"action":"SNI_ACTION_DENY"}]}}]}"#;
        const PASS: &[u8] = br#"{"profiles":[{"uid":"p","sniPolicy":{"rules":[
            {"match":{"sni":["*"]},"action":"SNI_ACTION_PASSTHROUGH"}]}}]}"#;
        for (dynamic, policy, name, expected) in [
            (false, None, "api.example.com", Action::Terminate),
            (false, Some(POLICY), "unmatched.test", Action::Passthrough),
            (false, Some(PASS), "api.example.com", Action::Terminate),
            (
                false,
                Some(PROXY_POLICY),
                "origin.test",
                Action::Passthrough,
            ),
            (
                false,
                Some(DENY),
                "blocked.example.com",
                Action::Passthrough,
            ),
            (true, Some(POLICY), "api.example.com", Action::Terminate),
            (
                true,
                Some(POLICY),
                "BLOCKED.EXAMPLE.COM.",
                Action::Passthrough,
            ),
            (true, Some(DENY), "blocked.example.com", Action::Deny),
        ] {
            let mut envoy = tls_filter(policy, Some(name.as_bytes()));
            let mut config = Filter {
                hosts: Arc::new(policy::GatewayHosts::new(
                    vec!["*.example.com".into()],
                    vec!["blocked.example.com".into()],
                    dynamic,
                )),
            };
            if expected == Action::Deny {
                envoy
                    .expect_set_filter_state_bytes()
                    .withf(|key, value| key == DENIAL_REASON_KEY && value == b"sni_policy_denied")
                    .times(1)
                    .return_const(true);
            }
            envoy
                .expect_set_filter_state_bytes()
                .withf(move |key, value| key == ACTION_KEY && value == expected.as_bytes())
                .times(1)
                .return_const(true);
            assert_eq!(config.on_accept(&mut envoy), Status::Continue, "{name}");
        }
    }

    #[test]
    fn static_routing_defaults_to_tls_passthrough() {
        for name in [
            b"api.example.com".as_slice(),
            b"A.B.EXAMPLE.COM.",
            b"xn--bcher-kva.example",
            b"node-1",
            b"origin.test",
        ] {
            let mut envoy = MockEnvoyListenerFilter::new();
            envoy
                .expect_get_filter_state_bytes()
                .withf(|key| key == ACTION_KEY)
                .once()
                .returning(|_| None);
            envoy
                .expect_get_detected_transport_protocol()
                .returning(|| Some(EnvoyBuffer::new(b"tls")));
            envoy
                .expect_get_requested_server_name()
                .returning(move || Some(EnvoyBuffer::new(name)));
            envoy
                .expect_set_filter_state_bytes()
                .withf(|key, value| key == ACTION_KEY && value == b"passthrough")
                .times(1)
                .return_const(true);
            assert_eq!(filter(false).on_accept(&mut envoy), Status::Continue);
        }
    }

    #[test]
    fn only_explicit_passthrough_restricts_tcp_scope() {
        const PASS: &[u8] = br#"{"profiles":[{"uid":"profile","sniPolicy":{"rules":[{"match":{"sni":["*"]},"action":"SNI_ACTION_PASSTHROUGH"}]}}]}"#;
        const DENY: &[u8] = br#"{"profiles":[{"uid":"profile","sniPolicy":{"rules":[{"match":{"sni":["*"]},"action":"SNI_ACTION_DENY"}]}}]}"#;
        const TCP_DENY: &[u8] = br#"{"profiles":[{"uid":"first","tcpPolicy":{"rules":[{"name":"deny","match":[{}],"action":"TCP_ACTION_DENY"}]}},{"uid":"profile","sniPolicy":{"rules":[{"match":{"sni":["*"]},"action":"SNI_ACTION_TLS_TERMINATION"}]}}]}"#;
        for (policy, host, action, restricted) in [
            (
                Some(POLICY),
                b"API.EXAMPLE.COM.".as_slice(),
                Action::Terminate,
                false,
            ),
            (
                Some(PASS),
                b"api.example.com".as_slice(),
                Action::Passthrough,
                true,
            ),
            (
                Some(DENY),
                b"api.example.com".as_slice(),
                Action::Deny,
                false,
            ),
            (
                Some(TCP_DENY),
                b"api.example.com".as_slice(),
                Action::Deny,
                false,
            ),
            (
                Some(POLICY),
                b"other.test".as_slice(),
                Action::Fallthrough,
                false,
            ),
            (None, b"api.example.com".as_slice(), Action::Deny, false),
        ] {
            let mut envoy = tls_filter(policy, Some(host));
            envoy
                .expect_set_filter_state_bytes()
                .withf(|k, v| k == connection::TCP_END_BEFORE_KEY && v == b"profile")
                .times(usize::from(restricted))
                .return_const(true);
            if action == Action::Deny {
                envoy
                    .expect_set_filter_state_bytes()
                    .withf(|k, _| k == DENIAL_REASON_KEY)
                    .times(1)
                    .return_const(true);
            }
            envoy
                .expect_set_filter_state_bytes()
                .withf(move |k, v| k == ACTION_KEY && v == action.as_bytes())
                .times(1)
                .return_const(true);
            assert_eq!(filter(true).on_accept(&mut envoy), Status::Continue);
        }
    }

    #[test]
    fn non_tls_does_not_read_policy() {
        for (protocol, action) in [
            (None, Action::Cleartext),
            (Some(b"raw_buffer".as_slice()), Action::Cleartext),
            (Some(b"quic".as_slice()), Action::Deny),
        ] {
            let mut envoy = MockEnvoyListenerFilter::new();
            envoy
                .expect_get_filter_state_bytes()
                .withf(|key| key == ACTION_KEY)
                .times(1)
                .returning(|_| None);
            envoy
                .expect_get_detected_transport_protocol()
                .returning(move || protocol.map(EnvoyBuffer::new));
            if action == Action::Deny {
                envoy
                    .expect_set_filter_state_bytes()
                    .withf(|key, value| {
                        key == DENIAL_REASON_KEY && value == b"connection_protocol_unsupported"
                    })
                    .times(1)
                    .return_const(true);
            }
            envoy
                .expect_set_filter_state_bytes()
                .withf(move |k, v| k == ACTION_KEY && v == action.as_bytes())
                .times(1)
                .return_const(true);
            assert_eq!(filter(true).on_accept(&mut envoy), Status::Continue);
        }
    }

    #[test]
    fn denial_reason_distinguishes_sni_tcp_and_policy_errors() {
        const RULES: &[u8] = br#"{"profiles":[{"uid":"profile","sniPolicy":{"rules":[{"match":{"sni":["baidu.com"]},"action":"SNI_ACTION_DENY"}]},"tcpPolicy":{"rules":[{"name":"reject-other-tcp","match":[{"cidrs":["0.0.0.0/0","::/0"]}],"action":"TCP_ACTION_DENY"}]}}]}"#;
        for (policy, name, reason) in [
            (Some(RULES), b"baidu.com".as_slice(), "sni_policy_denied"),
            (Some(RULES), b"google.com".as_slice(), "tcp_policy_denied"),
            (None, b"google.com".as_slice(), "connection_policy_missing"),
            (
                Some(b"invalid".as_slice()),
                b"google.com".as_slice(),
                "connection_policy_invalid",
            ),
            (Some(RULES), b"\xff.test".as_slice(), "sni_invalid"),
        ] {
            let mut envoy = tls_filter(policy, Some(name));
            envoy
                .expect_set_filter_state_bytes()
                .withf(move |key, value| key == DENIAL_REASON_KEY && value == reason.as_bytes())
                .times(1)
                .return_const(true);
            envoy
                .expect_set_filter_state_bytes()
                .withf(|key, value| key == ACTION_KEY && value == b"deny")
                .times(1)
                .return_const(true);
            assert_eq!(filter(true).on_accept(&mut envoy), Status::Continue);
        }
    }

    #[test]
    fn failed_denial_reason_write_closes_connection() {
        let mut envoy = tls_filter(None, Some(b"google.com"));
        envoy
            .expect_set_filter_state_bytes()
            .withf(|key, _| key == DENIAL_REASON_KEY)
            .times(1)
            .return_const(false);
        envoy
            .expect_close_socket()
            .withf(|reason| *reason == Some("agentio_denial_reason_write_failed"))
            .times(1)
            .return_const(());
        assert_eq!(filter(true).on_accept(&mut envoy), Status::StopIteration);
    }

    #[test]
    fn failed_action_write_closes_connection() {
        let mut envoy = tls_filter(Some(POLICY), Some(b"api.example.com"));
        envoy.expect_set_filter_state_bytes().return_const(false);
        envoy
            .expect_close_socket()
            .withf(|reason| *reason == Some("agentio_sni_action_write_failed"))
            .times(1)
            .return_const(());
        assert_eq!(filter(true).on_accept(&mut envoy), Status::StopIteration);
    }

    #[test]
    fn old_connect_action_cannot_override_the_module() {
        let mut envoy = MockEnvoyListenerFilter::new();
        envoy
            .expect_get_filter_state_bytes()
            .withf(|key| key == ACTION_KEY)
            .times(1)
            .returning(|_| Some(EnvoyBuffer::new(b"passthrough")));
        envoy
            .expect_close_socket()
            .withf(|reason| *reason == Some("agentio_sni_action_already_set"))
            .times(1)
            .return_const(());
        assert_eq!(filter(true).on_accept(&mut envoy), Status::StopIteration);
    }

    #[test]
    fn config_rejects_unknown_name_and_invalid_settings() {
        let mut envoy = MockEnvoyListenerFilterConfig::new();
        assert!(new_config::<_, MockEnvoyListenerFilter>(&mut envoy, FILTER_NAME, b"").is_some());
        assert!(new_config::<_, MockEnvoyListenerFilter>(&mut envoy, "typo", b"").is_none());
        for enabled in [true, false] {
            let config = format!(r#"{{"policy_enabled":{enabled}}}"#);
            assert!(
                new_config::<_, MockEnvoyListenerFilter>(
                    &mut envoy,
                    FILTER_NAME,
                    config.as_bytes()
                )
                .is_some()
            );
        }
        assert!(new_config::<_, MockEnvoyListenerFilter>(&mut envoy, FILTER_NAME, b"{}").is_none());
        assert!(
            new_config::<_, MockEnvoyListenerFilter>(
                &mut envoy,
                FILTER_NAME,
                br#"{"exclude_hosts":["*"]}"#
            )
            .is_none()
        );
    }
}
