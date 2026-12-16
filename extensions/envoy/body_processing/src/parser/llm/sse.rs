// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use super::Protocol;
use super::response::Result;
use crate::parser::BodyError;
use serde_json::Value;

// Reuse ordinary frame buffers across deltas. Release outliers after dispatch.
const MAX_REUSABLE_CAPACITY: usize = 64 * 1024;
// Allow a 4 MiB output field and its JSON envelope. Bound unfinished
// lines and multiline events before extending any buffers.
const MAX_FRAME_BYTES: usize = 8 << 20;

#[derive(Clone, Copy)]
pub(crate) struct Event<'a> {
    pub kind: &'a str,
    pub value: &'a Value,
    pub done: bool,
}

pub struct Framer {
    format: Protocol,
    seen: usize,
    frame_bytes: usize,
    line: Vec<u8>,
    data: String,
    name: String,
    first: bool,
    after_cr: bool,
}

impl Framer {
    pub fn new(format: Protocol) -> Self {
        Self {
            format,
            seen: 0,
            frame_bytes: 0,
            line: vec![],
            data: String::new(),
            name: String::new(),
            first: true,
            after_cr: false,
        }
    }
    pub fn push(
        &mut self,
        mut chunk: &[u8],
        mut emit: impl FnMut(Event<'_>) -> Result<()>,
    ) -> Result<()> {
        self.seen += chunk.len();
        if self.seen > 64 << 20 {
            return Err(BodyError::TooLarge);
        }
        while !chunk.is_empty() {
            if self.after_cr {
                self.after_cr = false;
                if chunk[0] == b'\n' {
                    chunk = &chunk[1..];
                    continue;
                }
            }
            let n = memchr::memchr2(b'\r', b'\n', chunk).unwrap_or(chunk.len());
            self.frame_bytes += n;
            if self.frame_bytes > MAX_FRAME_BYTES {
                return Err(BodyError::TooLarge);
            }
            self.line.extend_from_slice(&chunk[..n]);
            if n == chunk.len() {
                break;
            }
            self.after_cr = chunk[n] == b'\r';
            self.end_line(&mut emit)?;
            chunk = &chunk[n + 1..];
        }
        Ok(())
    }
    fn end_line(&mut self, emit: &mut impl FnMut(Event<'_>) -> Result<()>) -> Result<()> {
        let mut line = std::str::from_utf8(&self.line).map_err(|_| BodyError::InvalidSse)?;
        if self.first {
            line = line.strip_prefix('\u{feff}').unwrap_or(line);
            self.first = false;
        }
        if line.is_empty() {
            self.frame_bytes = 0;
            if !self.data.is_empty() {
                self.data.pop();
                let raw = self.data.trim();
                let done = raw == "[DONE]";
                let v = if done {
                    Value::Null
                } else {
                    let value: Value =
                        serde_json::from_str(raw).map_err(|_| BodyError::InvalidJson)?;
                    if !value.is_object() {
                        return Err(BodyError::InvalidJson);
                    }
                    value
                };
                let kind = match self.format {
                    Protocol::OpenaiChatCompletions => "",
                    Protocol::AnthropicMessages if done => return Err(BodyError::InvalidJson),
                    Protocol::OpenaiResponses if done => "",
                    Protocol::AnthropicMessages | Protocol::OpenaiResponses => {
                        let kind = v["type"].as_str().ok_or(BodyError::InvalidContent)?;
                        let default_event = self.format == Protocol::OpenaiResponses
                            && (self.name.is_empty() || self.name == "message");
                        if !default_event && kind != self.name {
                            return Err(BodyError::InvalidContent);
                        }
                        kind
                    }
                };
                emit(Event {
                    kind,
                    value: &v,
                    done,
                })?;
            }
            self.data.clear();
            self.name.clear();
            if self.data.capacity() > MAX_REUSABLE_CAPACITY {
                self.data = String::new();
            }
            if self.name.capacity() > MAX_REUSABLE_CAPACITY {
                self.name = String::new();
            }
        } else {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => {
                    self.name.clear();
                    self.name.push_str(value);
                }
                "data" => {
                    // Reserve the newline too, so a large single line only grows once.
                    self.data.reserve(value.len() + 1);
                    self.data.push_str(value);
                    self.data.push('\n');
                }
                _ => {}
            }
        }
        self.line.clear();
        if self.line.capacity() > MAX_REUSABLE_CAPACITY {
            self.line = Vec::new();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_limit_applies_before_buffering_across_chunks_and_lines() {
        let limit = MAX_FRAME_BYTES;
        let mut framer = Framer::new(Protocol::OpenaiChatCompletions);
        framer.push(&vec![b'x'; limit], |_| unreachable!()).unwrap();
        assert_eq!(
            framer.push(b"x", |_| unreachable!()),
            Err(BodyError::TooLarge)
        );
        assert_eq!(framer.line.len(), limit);

        let mut framer = Framer::new(Protocol::OpenaiChatCompletions);
        let line = format!("data: {}\r\n", " ".repeat(limit / 2 - 6));
        framer.push(line.as_bytes(), |_| unreachable!()).unwrap();
        framer.push(line.as_bytes(), |_| unreachable!()).unwrap();
        assert_eq!(
            framer.push(b"data: ", |_| unreachable!()),
            Err(BodyError::TooLarge)
        );
    }

    #[test]
    fn blank_lines_reset_the_frame_limit_inside_a_chunk() {
        let mut framer = Framer::new(Protocol::OpenaiChatCompletions);
        let frame = format!("data: {}{{}}\r\n\r\n", " ".repeat(4 << 20));
        let mut count = 0;
        framer
            .push(frame.repeat(2).as_bytes(), |_| {
                count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn dispatch_releases_large_frame_buffers_and_accepts_the_next_frame() {
        let mut framer = Framer::new(Protocol::OpenaiChatCompletions);
        let body = format!("data: {{\"text\":\"{}\"}}\n\n", "x".repeat(4 << 20));
        let mut sizes = Vec::new();
        let mut emit = |e: Event<'_>| {
            sizes.push(e.value["text"].as_str().unwrap().len());
            Ok(())
        };
        for part in body.as_bytes().chunks(16 << 10) {
            framer.push(part, &mut emit).unwrap();
        }
        assert!(framer.line.capacity() <= MAX_REUSABLE_CAPACITY);
        assert!(framer.data.capacity() <= MAX_REUSABLE_CAPACITY);
        framer.push(b"data: {\"text\":\"ok\"}\n\n", emit).unwrap();
        assert_eq!(sizes, [4 << 20, 2]);
    }
}
