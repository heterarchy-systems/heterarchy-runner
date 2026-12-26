//! Unified async child stdio pipe allocation and strictly bounded NDJSON line reading.

use std::io;
use std::process::Stdio;

use tokio::io::AsyncReadExt as _;
use tokio::net::unix::pipe;

use crate::command::PromptDelivery;

/// Paired parent async pipe ends and child blocking `Stdio` descriptors.
pub struct ChildStdioPipes {
    pub stdin_tx: pipe::Sender,
    pub stdin_stdio: Stdio,
    pub stdout_rx: pipe::Receiver,
    pub stdout_stdio: Stdio,
    pub stderr_rx: pipe::Receiver,
    pub stderr_stdio: Stdio,
}

/// Allocated pipes for one cold CLI child execution.
pub(crate) struct ColdChildPipes {
    /// Prompt writer and payload; `None` when the prompt travels in `argv`.
    pub(crate) stdin: Option<(pipe::Sender, Vec<u8>)>,
    pub(crate) stdin_stdio: Stdio,
    pub(crate) stdout_rx: pipe::Receiver,
    pub(crate) stdout_stdio: Stdio,
    pub(crate) stderr_rx: pipe::Receiver,
    pub(crate) stderr_stdio: Stdio,
}

impl ChildStdioPipes {
    /// Allocate non-blocking parent ends and blocking child descriptors for stdin/stdout/stderr.
    ///
    /// # Errors
    /// Returns [`io::Error`] if OS pipe creation or descriptor conversion fails.
    pub fn allocate() -> io::Result<Self> {
        let (stdin_tx, stdin_rx) = pipe::pipe()?;
        let (stdout_tx, stdout_rx) = pipe::pipe()?;
        let (stderr_tx, stderr_rx) = pipe::pipe()?;
        Ok(Self {
            stdin_tx,
            stdin_stdio: Stdio::from(stdin_rx.into_blocking_fd()?),
            stdout_rx,
            stdout_stdio: Stdio::from(stdout_tx.into_blocking_fd()?),
            stderr_rx,
            stderr_stdio: Stdio::from(stderr_tx.into_blocking_fd()?),
        })
    }

    /// Allocate stdout/stderr pipes plus the stdin wiring matching `prompt_delivery`.
    ///
    /// # Errors
    /// Returns [`io::Error`] if OS pipe creation or descriptor conversion fails.
    pub(crate) fn allocate_for_delivery(
        prompt_delivery: PromptDelivery,
    ) -> io::Result<ColdChildPipes> {
        let (stdout_tx, stdout_rx) = pipe::pipe()?;
        let (stderr_tx, stderr_rx) = pipe::pipe()?;
        let stdout_stdio = Stdio::from(stdout_tx.into_blocking_fd()?);
        let stderr_stdio = Stdio::from(stderr_tx.into_blocking_fd()?);
        let (stdin, stdin_stdio) = match prompt_delivery {
            PromptDelivery::ArgvInline => (None, Stdio::null()),
            PromptDelivery::StdinBytes(payload) => {
                let (tx, rx) = pipe::pipe()?;
                (Some((tx, payload)), Stdio::from(rx.into_blocking_fd()?))
            }
        };
        Ok(ColdChildPipes {
            stdin,
            stdin_stdio,
            stdout_rx,
            stdout_stdio,
            stderr_rx,
            stderr_stdio,
        })
    }
}

/// Outcome of reading a single bounded newline-delimited frame from a child pipe.
#[derive(Debug, PartialEq, Eq)]
pub enum PipeLineRead {
    Line(Vec<u8>),
    Eof,
    LineTooLong,
}

/// Strictly bounded NDJSON/line reader enforcing `max_line_bytes` per line before extending
/// its internal buffer.
pub struct BoundedPipeLineReader {
    rx: pipe::Receiver,
    read_buf: Vec<u8>,
    pending: Vec<u8>,
    /// Length of the `pending` prefix already known to hold no newline.
    scanned: usize,
    eof: bool,
}

impl BoundedPipeLineReader {
    /// Wrap a pipe receiver using a chunk buffer of `chunk_bytes`.
    #[must_use]
    pub fn new(rx: pipe::Receiver, chunk_bytes: usize) -> Self {
        Self {
            rx,
            read_buf: vec![0_u8; chunk_bytes.max(1)],
            pending: Vec::with_capacity(chunk_bytes.clamp(64, 8 * 1024)),
            scanned: 0,
            eof: false,
        }
    }

    /// Return `true` once the underlying pipe has reached EOF or errored.
    #[must_use]
    pub const fn is_eof(&self) -> bool {
        self.eof
    }

    /// Read the next line (stripping trailing `\r\n` or `\n`), failing closed with
    /// [`PipeLineRead::LineTooLong`] before buffering a line longer than `max_line_bytes`.
    pub async fn next_line(&mut self, max_line_bytes: usize) -> PipeLineRead {
        loop {
            let unscanned = &self.pending[self.scanned..];
            if let Some(pos) = unscanned.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.pending.drain(..=self.scanned + pos).collect();
                self.scanned = 0;
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return PipeLineRead::Line(line);
            }
            self.scanned = self.pending.len();
            if self.eof {
                if self.pending.is_empty() {
                    return PipeLineRead::Eof;
                }
                self.scanned = 0;
                return PipeLineRead::Line(std::mem::take(&mut self.pending));
            }
            match self.rx.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => self.eof = true,
                Ok(n) => {
                    let chunk = &self.read_buf[..n];
                    let line_part = chunk.iter().position(|&b| b == b'\n').unwrap_or(n);
                    if self.pending.len().saturating_add(line_part) > max_line_bytes {
                        self.pending.clear();
                        self.scanned = 0;
                        return PipeLineRead::LineTooLong;
                    }
                    self.pending.extend_from_slice(chunk);
                }
            }
        }
    }
}
