//! SSE client for `/v1/runs/stream` and the replay endpoints.

use std::net::SocketAddr;

use axum::http::{HeaderMap, Method, StatusCode};
use heterarchy_runner_core::{CliLiveEvent, CliRunResponse, CliRunStartedEvent};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use serde_json::Value;

use super::{Exchange, TestResult};

pub struct SseFrame {
    pub event: String,
    pub data: String,
}

/// Open SSE response. Dropping it is a client disconnect.
pub struct SseClient {
    pub headers: HeaderMap,
    body: Incoming,
    buffer: Vec<u8>,
    _exchange: Exchange,
}

/// Everything a finished stream delivered.
pub struct SseTranscript {
    pub started: Option<CliRunStartedEvent>,
    pub events: Vec<CliLiveEvent>,
    pub response: CliRunResponse,
}

impl SseTranscript {
    pub fn started(&self) -> TestResult<&CliRunStartedEvent> {
        self.started
            .as_ref()
            .ok_or_else(|| "missing started SSE event".into())
    }

    pub fn sequences(&self) -> Vec<u64> {
        self.events.iter().map(|event| event.sequence).collect()
    }
}

impl SseClient {
    pub async fn run(addr: SocketAddr, body: &Value) -> TestResult<Self> {
        Self::open(addr, Method::POST, "/v1/runs/stream", Some(body)).await
    }

    pub async fn replay(addr: SocketAddr, path: &str) -> TestResult<Self> {
        Self::open(addr, Method::GET, path, None).await
    }

    async fn open(
        addr: SocketAddr,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> TestResult<Self> {
        let mut exchange = Exchange::send(addr, method, path, &[], body).await?;
        let (parts, body) = exchange.take_response()?.into_parts();
        assert_eq!(parts.status, StatusCode::OK);
        Ok(Self {
            headers: parts.headers,
            body,
            buffer: Vec::new(),
            _exchange: exchange,
        })
    }

    pub async fn next_frame(&mut self) -> TestResult<Option<SseFrame>> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|pair| pair == b"\n\n") {
                let block = String::from_utf8(self.buffer.drain(..end + 2).collect())?;
                let field = |name: &str| {
                    block
                        .lines()
                        .filter_map(|line| line.strip_prefix(name))
                        .map(str::trim_start)
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let (event, data) = (field("event:"), field("data:"));
                if event.is_empty() && data.is_empty() {
                    continue;
                }
                return Ok(Some(SseFrame { event, data }));
            }
            let Some(frame) = self.body.frame().await else {
                return Ok(None);
            };
            if let Some(data) = frame?.data_ref() {
                self.buffer.extend_from_slice(data);
            }
        }
    }

    /// Read up to the first live event, proving that the child is running.
    pub async fn next_live_event(&mut self) -> TestResult<CliLiveEvent> {
        while let Some(frame) = self.next_frame().await? {
            if frame.event == "cli_event" {
                return Ok(serde_json::from_str(&frame.data)?);
            }
        }
        Err("stream ended before a live event".into())
    }

    pub async fn collect(mut self) -> TestResult<SseTranscript> {
        let (mut started, mut events) = (None, Vec::new());
        while let Some(frame) = self.next_frame().await? {
            match frame.event.as_str() {
                "started" => started = Some(serde_json::from_str(&frame.data)?),
                "cli_event" => events.push(serde_json::from_str(&frame.data)?),
                "final" => {
                    return Ok(SseTranscript {
                        started,
                        events,
                        response: serde_json::from_str(&frame.data)?,
                    });
                }
                _ => {}
            }
        }
        Err("stream ended without a final event".into())
    }
}

pub async fn stream_run(addr: SocketAddr, body: &Value) -> TestResult<SseTranscript> {
    SseClient::run(addr, body).await?.collect().await
}
