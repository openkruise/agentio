// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use crate::{
    FilterOutput,
    config::{FilterChain, LlmParserLimits},
    filters::{BodyFilter, RequestHeaders},
    parser::Format,
};
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyHttpFilter;

mod gzip;
mod input;
pub(crate) use crate::parser::ParserDirection;
pub(crate) use input::DirectionStream;

#[derive(Clone, Copy)]
pub(crate) enum Side {
    Request,
    Response,
}

#[derive(Default)]
pub(crate) struct ActiveChain {
    request: DirectionStream,
    response: DirectionStream,
    pending: Vec<Box<dyn BodyFilter>>,
    format: Format,
    response_parser: LlmParserLimits,
}

fn content_type(envoy: &impl EnvoyHttpFilter, side: Side) -> String {
    match side {
        Side::Request => envoy.get_request_header_value("content-type"),
        Side::Response => envoy.get_response_header_value("content-type"),
    }
    .map(|b| String::from_utf8_lossy(b.as_slice()).into_owned())
    .unwrap_or_default()
}

// Repeated header lines describe stacked codings just like a comma-separated list.
fn content_encoding(envoy: &impl EnvoyHttpFilter, side: Side) -> String {
    let values = match side {
        Side::Request => envoy.get_request_header_values("content-encoding"),
        Side::Response => envoy.get_response_header_values("content-encoding"),
    };
    values
        .iter()
        .map(|value| String::from_utf8_lossy(value.as_slice()))
        .collect::<Vec<_>>()
        .join(",")
}

impl ActiveChain {
    pub(crate) fn stream(&mut self, side: Side) -> &mut DirectionStream {
        match side {
            Side::Request => &mut self.request,
            Side::Response => &mut self.response,
        }
    }

    pub(crate) fn start_request(
        &mut self,
        chain: &FilterChain,
        format: Format,
        path: &str,
        envoy: &impl EnvoyHttpFilter,
        output: &mut FilterOutput,
    ) {
        self.format = format;
        self.response_parser = chain.response_parser();
        let headers = RequestHeaders {
            chain: &chain.name,
            path,
            format,
        };
        let mut requests = Vec::new();
        for (index, filter) in chain.filters.iter().enumerate() {
            let active = filter.start(&headers, index, envoy, output);
            requests.extend(active.request);
            self.pending.extend(active.response);
        }
        if requests.is_empty() {
            return;
        }
        self.request = DirectionStream::new(
            ParserDirection::Request(chain.request_parser()),
            format,
            &content_type(envoy, Side::Request),
            &content_encoding(envoy, Side::Request),
            requests,
        );
    }

    pub(crate) fn start_response(&mut self, envoy: &impl EnvoyHttpFilter) {
        let contexts = std::mem::take(&mut self.pending);
        if !contexts.is_empty() {
            self.response = DirectionStream::new(
                ParserDirection::Response(self.response_parser),
                self.format,
                &content_type(envoy, Side::Response),
                &content_encoding(envoy, Side::Response),
                contexts,
            );
        }
    }
}
