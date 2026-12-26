//! Unified async child stdio pipe allocation and strictly bounded NDJSON line reading.

use std::io;
use std::process::Stdio;

use tokio::io::AsyncReadExt as _;
use tokio::net::unix::pipe;

/// Paired parent async pipe ends and child blocking `Stdio` descriptors.
pub struct ChildStdioPipes {
    pub stdin_tx: pipe::Sender,
    pub stdin_stdio: Stdio,
    pub stdout_rx: pipe::Receiver,
    pub stdout_stdio: Stdio,
    pub stderr_rx: pipe::Receiver,
    pub stderr_stdio: Stdio,
}

/// Explicit child `stdin` pipe wiring paired with [`crate::command::PromptDelivery`].
pub(crate) enum StdinPipePlan {
    Null,
    Piped { tx: pipe::Sender, payload: Vec<u8> },
}

/// Allocated pipes for one cold CLI child execution.
pub(crate) struct ColdChildPipes {
    pub(crate) stdin_plan: StdinPipePlan,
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

    /// Allocate stdout/stderr pipes plus an explicit [`StdinPipePlan`] matching `prompt_delivery`.
    ///
    /// # Errors
    /// Returns [`io::Error`] if OS pipe creation or descriptor conversion fails.
    pub(crate) fn allocate_for_delivery(
        prompt_delivery: crate::command::PromptDelivery,
    ) -> io::Result<ColdChildPipes> {
        let (stdout_tx, stdout_rx) = pipe::pipe()?;
        let (stderr_tx, stderr_rx) = pipe::pipe()?;
        let stdout_stdio = Stdio::from(stdout_tx.into_blocking_fd()?);
        let stderr_stdio = Stdio::from(stderr_tx.into_blocking_fd()?);
        let (stdin_plan, stdin_stdio) = match prompt_delivery {
            crate::command::PromptDelivery::ArgvInline => (StdinPipePlan::Null, Stdio::null()),
            crate::command::PromptDelivery::StdinBytes(payload) => {
                let (tx, rx) = pipe::pipe()?;
                (
                    StdinPipePlan::Piped { tx, payload },
                    Stdio::from(rx.into_blocking_fd()?),
                )
            }
        };
        Ok(ColdChildPipes {
            stdin_plan,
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

/// Strictly bounded NDJSON/line reader enforcing `max_line_bytes` before extending
/// its internal buffer.
pub struct BoundedPipeLineReader {
    rx: pipe::Receiver,
    read_buf: Vec<u8>,
    pending: Vec<u8>,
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
            eof: false,
        }
    }

    /// Return `true` once the underlying pipe has reached EOF or errored.
    #[must_use]
    pub const fn is_eof(&self) -> bool {
        self.eof
    }

    /// Read the next line (stripping trailing `\r\n` or `\n`), failing closed with
    /// [`PipeLineRead::LineTooLong`] before growing `pending` past `max_line_bytes`.
    pub async fn next_line(&mut self, max_line_bytes: usize) -> PipeLineRead {
        loop {
            if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.pending.drain(..=pos).collect();
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return PipeLineRead::Line(line);
            }
            if self.eof {
                if self.pending.is_empty() {
                    return PipeLineRead::Eof;
                }
                return PipeLineRead::Line(std::mem::take(&mut self.pending));
            }
            match self.rx.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => self.eof = true,
                Ok(n) => {
                    if self.pending.len().saturating_add(n) > max_line_bytes {
                        self.pending.clear();
                        return PipeLineRead::LineTooLong;
                    }
                    self.pending.extend_from_slice(&self.read_buf[..n]);
                }
            }
        }
    }
}
