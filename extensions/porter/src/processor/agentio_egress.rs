// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Instant};

use hickory_resolver::{TokioResolver, config::LookupIpStrategy};
use tokio::sync::{OnceCell, Semaphore};
use tonic::Status;

use super::{
    ParsedRequest, ResolveRequest, Resolved, allowed, headers, identity, identity_metadata,
};
use crate::{
    metrics::{ConnectResult, Metrics, Protocol},
    view::{self, View},
    wire::extproc,
};

pub(super) fn parse<'a>(
    request_headers: Option<&extproc::HttpHeaders>,
    attributes: Option<&'a prost_types::Struct>,
    enable_hostname_connect: bool,
) -> Result<ParsedRequest<'a>, Status> {
    let headers = headers(request_headers)?;
    if headers.method != "CONNECT" || headers.authority.is_empty() {
        return Err(Status::invalid_argument(
            "unexpected method or missing request authority",
        ));
    }
    Ok(ParsedRequest {
        hostname: parse_target(&headers.authority, enable_hostname_connect)?,
        resolution: ResolveRequest {
            identity: identity(attributes),
            connection_policy: true,
        },
    })
}

fn parse_target(
    authority: &str,
    enable_hostname_connect: bool,
) -> Result<Option<(String, u16)>, Status> {
    if let Ok(address) = authority.parse::<std::net::SocketAddr>() {
        return if address.port() == 0 {
            Err(Status::invalid_argument("invalid CONNECT port"))
        } else {
            Ok(None)
        };
    }
    if !enable_hostname_connect {
        return Err(Status::invalid_argument(
            "CONNECT target must be numeric IP:port",
        ));
    }
    let invalid = || Status::invalid_argument("invalid CONNECT host:port");
    let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let port = port.parse::<u16>().map_err(|_| invalid())?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if port == 0
        || host.len() > 253
        || host.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || label
                    .bytes()
                    .any(|b| !b.is_ascii_alphanumeric() && b != b'-')
        })
    {
        return Err(invalid());
    }
    // A trailing root dot suppresses the gateway Pod's search list and ndots.
    Ok(Some((format!("{host}."), port)))
}

pub(super) async fn lookup(
    host: String,
    port: u16,
    deadline: tokio::time::Instant,
) -> anyhow::Result<String> {
    static DNS: OnceCell<TokioResolver> = OnceCell::const_new();
    static PENDING: Semaphore = Semaphore::const_new(4096);
    let _permit = PENDING.try_acquire()?;
    let resolver = DNS
        .get_or_try_init(|| async {
            let mut builder = TokioResolver::builder_tokio()?;
            builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
            builder.build()
        })
        .await?;
    let answer = tokio::time::timeout_at(deadline, resolver.lookup_ip(host)).await??;
    let ip = answer
        .iter()
        .find(|ip| ip.is_ipv4())
        .ok_or_else(|| anyhow::anyhow!("no IPv4 answer"))?;
    Ok(format!("{ip}:{port}"))
}

pub(super) fn encode(resolved: Resolved, address: Option<String>) -> extproc::ProcessingResponse {
    let mut metadata = identity_metadata(resolved.workload.as_ref(), resolved.instance);
    if let Some(address) = address {
        metadata.insert("resolved_address".into(), view::string(address));
    }
    if let Some(sandbox) = &resolved.sandbox {
        let View::Sandbox(sandbox) = sandbox.as_ref() else {
            unreachable!("typed Sandbox watch")
        };
        metadata.insert(
            "sandbox".into(),
            view::object([("id".into(), view::string(&sandbox.uid))]),
        );
    }
    let mut profiles = Vec::with_capacity(resolved.profiles.len() + 1);
    for resource in &resolved.profiles {
        let View::SecurityProfile(profile) = resource.as_ref() else {
            unreachable!("typed SecurityProfile watch")
        };
        profiles.push(profile.connection_json.as_str());
    }
    if let Some(sandbox) = &resolved.sandbox {
        let View::Sandbox(sandbox) = sandbox.as_ref() else {
            unreachable!("typed Sandbox watch")
        };
        if let Some(profile) = &sandbox.profile {
            profiles.push(profile.connection_json.as_str());
        }
    }
    // Each fragment is already a validated JSON object, in binding order.
    const PREFIX: &str = r#"{"profiles":["#;
    const SUFFIX: &str = "]}";
    let bytes = profiles.iter().map(|p| p.len() + 1).sum::<usize>();
    let mut json = String::with_capacity(PREFIX.len() + bytes + SUFFIX.len());
    json.push_str(PREFIX);
    for (i, profile) in profiles.into_iter().enumerate() {
        if i != 0 {
            json.push(',');
        }
        json.push_str(profile);
    }
    json.push_str(SUFFIX);
    metadata.insert(
        "connection".into(),
        view::object([("policy".into(), view::string(json))]),
    );
    allowed(metadata)
}

pub(super) struct ConnectMeasurement {
    pub metrics: Arc<Metrics>,
    pub started: Instant,
    pub result: &'static str,
}

impl Drop for ConnectMeasurement {
    fn drop(&mut self) {
        self.metrics
            .connect_results
            .get_or_create(&ConnectResult {
                protocol: "tcp",
                result: self.result,
            })
            .inc();
        self.metrics
            .connect
            .get_or_create(&Protocol { protocol: "tcp" })
            .observe(self.started.elapsed().as_secs_f64());
    }
}

#[cfg(test)]
mod tests {
    use super::parse_target;

    #[test]
    fn only_hostnames_need_absolute_dns_queries() {
        for target in ["192.0.2.1:443", "[2001:db8::1]:443"] {
            assert_eq!(parse_target(target, false).unwrap(), None);
            assert_eq!(parse_target(target, true).unwrap(), None);
        }
        for target in ["db.team:3306", "db.team.:3306"] {
            assert!(parse_target(target, false).is_err());
            assert_eq!(
                parse_target(target, true).unwrap(),
                Some(("db.team.".into(), 3306))
            );
        }
        for target in ["db", "db:0", "db:+80", "db:65536", "db..team:443", ":443"] {
            assert!(parse_target(target, true).is_err(), "{target}");
        }
    }
}
