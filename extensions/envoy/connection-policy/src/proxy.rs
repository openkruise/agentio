// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

//! Decodes the final EPE proxy selection and validates its endpoint.
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Decision {
    #[serde(rename = "proxyURL")]
    proxy_url: String,
    proxy_address: SocketAddr,
}

#[derive(Debug, PartialEq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

// An earlier HTTP filter may already have supplied origin SNI. Explicitly
// override it with an empty name for IP peers, retaining certificate checks.
pub fn set_tls_identity(host: &str, mut set: impl FnMut(&[u8], &[u8]) -> bool) -> bool {
    let ip = host.parse::<IpAddr>().ok();
    let sni = if ip.is_some() { "" } else { host };
    let san = ip.map(|ip| ip.to_string());
    set(b"envoy.network.upstream_server_name", sni.as_bytes())
        && set(
            b"envoy.network.upstream_subject_alt_names",
            san.as_deref().unwrap_or(host).as_bytes(),
        )
}

// Deliberately accept only canonical Parse output installed by the compiler.
// Rejecting additional forms is safe; accepting URL syntax differently is not.
pub fn endpoint(url: &str) -> Result<Endpoint, &'static str> {
    let (scheme, authority) = url.split_once("://").ok_or("agentio_proxy_url_invalid")?;
    let tls = match scheme {
        "http" => false,
        "https" => true,
        _ => return Err("agentio_proxy_url_invalid"),
    };
    if url.len() > 2048 {
        return Err("agentio_proxy_url_invalid");
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or("agentio_proxy_url_invalid")?;
        let ip = host
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "agentio_proxy_url_invalid")?;
        if host != host.to_ascii_lowercase() {
            return Err("agentio_proxy_url_invalid");
        }
        (ip.to_string(), port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .ok_or("agentio_proxy_url_invalid")?;
        if host != host.to_ascii_lowercase()
            || !crate::policy::valid_pattern(host)
            || host.contains('*')
            || host.ends_with('.')
        {
            return Err("agentio_proxy_url_invalid");
        }
        (host.to_owned(), port)
    };
    let number = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or("agentio_proxy_url_invalid")?;
    if number.to_string() != port {
        return Err("agentio_proxy_url_invalid");
    }
    Ok(Endpoint {
        host,
        port: number,
        tls,
    })
}

pub fn verify(value: &[u8]) -> Result<(SocketAddr, Endpoint), &'static str> {
    let decision: Decision =
        serde_json::from_slice(value).map_err(|_| "agentio_proxy_decision_invalid")?;
    let address = decision.proxy_address;
    let endpoint = endpoint(&decision.proxy_url)?;
    if address.port() != endpoint.port
        || matches!(address, SocketAddr::V6(addr) if addr.scope_id() != 0)
        || endpoint
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical() != address.ip().to_canonical())
    {
        return Err("agentio_proxy_address_invalid");
    }
    Ok((address, endpoint))
}
