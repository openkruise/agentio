// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use crate::tcp::Prefix;
use std::net::{IpAddr, SocketAddr};

pub const UPSTREAM_KEY: &[u8] = b"agentio.route.upstream";
pub const PIN_KEY: &[u8] = b"envoy.network.transport_socket.original_dst_address";

pub fn select(
    candidates: impl IntoIterator<Item = SocketAddr>,
    denied: &[Prefix],
    permits: impl Fn(SocketAddr) -> bool,
) -> Option<SocketAddr> {
    candidates.into_iter().find(|target| {
        !denied.iter().any(|prefix| prefix.contains(target.ip())) && permits(*target)
    })
}

#[derive(Debug, PartialEq)]
pub enum Target {
    Address(SocketAddr),
    Hostname(String, u16),
}

// Embedded ports override the fallback, matching DFP's host normalization.
pub fn target(value: &str, fallback: u16) -> Result<Target, &'static str> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err("zero port");
        }
        return Ok(Target::Address(addr));
    }
    let unbracketed = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(value);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if fallback == 0 {
            return Err("explicit port required");
        }
        return Ok(Target::Address(SocketAddr::new(ip, fallback)));
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or("invalid port")?,
        ),
        None if fallback > 0 => (value, fallback),
        None => return Err("explicit port required"),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_and_connection_policy_both_apply() {
        let denied =
            serde_json::from_str::<Vec<Prefix>>(r#"["127.0.0.0/8", "2001:db8::/32"]"#).unwrap();
        let addresses = [
            "127.0.0.1:80",
            "[::ffff:127.0.0.1]:80",
            "[2001:db8::1]:80",
            "192.0.2.1:80",
            "192.0.2.2:80",
        ]
        .map(|s| s.parse().unwrap())
        .to_vec();
        assert_eq!(
            select(addresses.clone(), &denied, |_| true),
            Some("192.0.2.1:80".parse().unwrap())
        );
        assert_eq!(
            select(addresses.clone(), &denied, |a| a.ip().to_string()
                != "192.0.2.1"),
            Some("192.0.2.2:80".parse().unwrap())
        );
        assert_eq!(select(addresses, &denied, |_| false), None);
    }
}
