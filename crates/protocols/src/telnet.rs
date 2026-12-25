use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use tc_core::{CoreError, CoreResult, Protocol, SessionBackend, SessionEvent, SessionId, SessionState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const READ_BUFFER_SIZE: usize = 4096;

// RFC 854 Telnet command bytes
pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;
pub const SB: u8 = 250;
pub const SE: u8 = 240;

// Common Telnet option codes
pub const OPT_ECHO: u8 = 1;
pub const OPT_SGA: u8 = 3;
pub const OPT_NAWS: u8 = 31;

/// Output produced by parsing a chunk of raw Telnet stream bytes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TelnetParseResult {
    /// Terminal payload bytes with IAC sequences stripped and `0xFF 0xFF` unescaped.
    pub data: Vec<u8>,
    /// Protocol negotiation replies to write back to the peer.
    pub responses: Vec<u8>,
    /// Set to `true` if the server requested `DO NAWS` in this chunk.
    pub naws_requested: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Data,
    Iac,
    Will,
    Wont,
    Do,
    Dont,
    Subneg,
    SubnegIac,
}

/// Stateful RFC 854 Telnet stream parser safe across arbitrary TCP read boundaries.
#[derive(Debug, Clone)]
pub struct TelnetParser {
    state: ParserState,
}

impl Default for TelnetParser {
    fn default() -> Self {
        Self::new()
    }
}

impl TelnetParser {
    pub fn new() -> Self {
        Self {
            state: ParserState::Data,
        }
    }

    /// Feed raw bytes received from the Telnet TCP stream and separate
    /// terminal data from IAC negotiation commands.
    pub fn feed(&mut self, input: &[u8]) -> TelnetParseResult {
        let mut result = TelnetParseResult {
            data: Vec::with_capacity(input.len()),
            responses: Vec::new(),
            naws_requested: false,
        };

        for &byte in input {
            match self.state {
                ParserState::Data => {
                    if byte == IAC {
                        self.state = ParserState::Iac;
                    } else {
                        result.data.push(byte);
                    }
                }
                ParserState::Iac => match byte {
                    IAC => {
                        // Escaped literal 0xFF
                        result.data.push(IAC);
                        self.state = ParserState::Data;
                    }
                    WILL => self.state = ParserState::Will,
                    WONT => self.state = ParserState::Wont,
                    DO => self.state = ParserState::Do,
                    DONT => self.state = ParserState::Dont,
                    SB => self.state = ParserState::Subneg,
                    _ => {
                        // 2-byte command (NOP, GA, DM, etc.) — ignore.
                        self.state = ParserState::Data;
                    }
                },
                ParserState::Will => {
                    match byte {
                        OPT_ECHO | OPT_SGA => result.responses.extend_from_slice(&[IAC, DO, byte]),
                        opt => result.responses.extend_from_slice(&[IAC, DONT, opt]),
                    }
                    self.state = ParserState::Data;
                }
                ParserState::Wont => {
                    result.responses.extend_from_slice(&[IAC, DONT, byte]);
                    self.state = ParserState::Data;
                }
                ParserState::Do => {
                    match byte {
                        OPT_NAWS => {
                            result.responses.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                            result.naws_requested = true;
                        }
                        OPT_SGA => result.responses.extend_from_slice(&[IAC, WILL, OPT_SGA]),
                        opt => result.responses.extend_from_slice(&[IAC, WONT, opt]),
                    }
                    self.state = ParserState::Data;
                }
                ParserState::Dont => {
                    result.responses.extend_from_slice(&[IAC, WONT, byte]);
                    self.state = ParserState::Data;
                }
                ParserState::Subneg => {
                    if byte == IAC {
                        self.state = ParserState::SubnegIac;
                    }
                }
                ParserState::SubnegIac => {
                    if byte == SE {
                        self.state = ParserState::Data;
                    } else if byte == IAC {
                        // Escaped IAC inside subnegotiation data.
                        self.state = ParserState::Subneg;
                    } else {
                        self.state = ParserState::Subneg;
                    }
                }
            }
        }

        result
    }
}

/// Stateless helper to parse a complete chunk of Telnet bytes.
pub fn parse_telnet_stream(input: &[u8]) -> TelnetParseResult {
    let mut parser = TelnetParser::new();
    parser.feed(input)
}

/// Encode an RFC 1073 NAWS (Negotiate About Window Size) subnegotiation packet,
/// escaping any `0xFF` bytes inside the dimensions as `0xFF 0xFF`.
pub fn encode_naws(cols: u16, rows: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(13);
    buf.extend_from_slice(&[IAC, SB, OPT_NAWS]);
    for b in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
        if b == IAC {
            buf.push(IAC);
        }
        buf.push(b);
    }
    buf.extend_from_slice(&[IAC, SE]);
    buf
}

/// Configuration for a Telnet TCP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelnetConfig {
    pub host: String,
    pub port: u16,
    pub cols: u16,
    pub rows: u16,
}

impl TelnetConfig {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            cols: 80,
            rows: 24,
        }
    }
}

/// Pure-Rust async Telnet session backend (RFC 854 + NAWS).
pub struct TelnetBackend {
    id: SessionId,
    state: Arc<RwLock<SessionState>>,
    writer: Arc<AsyncMutex<Option<OwnedWriteHalf>>>,
    size: Arc<Mutex<(u16, u16)>>,
    naws_enabled: Arc<AtomicBool>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    events: Mutex<Option<mpsc::UnboundedReceiver<SessionEvent>>>,
    tx: mpsc::UnboundedSender<SessionEvent>,
}

impl TelnetBackend {
    /// Connect to a remote Telnet server over TCP.
    pub async fn connect(config: TelnetConfig) -> CoreResult<Self> {
        if config.host.is_empty() {
            return Err(CoreError::InvalidTarget("telnet host cannot be empty".to_string()));
        }

        let stream = TcpStream::connect((config.host.as_str(), config.port)).await?;
        let _ = stream.set_nodelay(true);
        let (mut reader, writer) = stream.into_split();

        let id = SessionId::new();
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(RwLock::new(SessionState::Connected));
        let writer = Arc::new(AsyncMutex::new(Some(writer)));
        let size = Arc::new(Mutex::new((config.cols.max(1), config.rows.max(1))));
        let naws_enabled = Arc::new(AtomicBool::new(false));

        let _ = tx.send(SessionEvent::StateChanged(SessionState::Connected));

        let reader_tx = tx.clone();
        let reader_state = Arc::clone(&state);
        let reader_writer = Arc::clone(&writer);
        let reader_size = Arc::clone(&size);
        let reader_naws = Arc::clone(&naws_enabled);

        let reader_task = tokio::spawn(async move {
            let mut parser = TelnetParser::new();
            let mut buf = [0u8; READ_BUFFER_SIZE];

            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => {
                        debug!("telnet TCP stream closed by peer");
                        break;
                    }
                    Ok(n) => {
                        let parsed = parser.feed(&buf[..n]);

                        if !parsed.responses.is_empty() || parsed.naws_requested {
                            let mut out = parsed.responses;
                            if parsed.naws_requested {
                                reader_naws.store(true, Ordering::Release);
                                let (cols, rows) = reader_size
                                    .lock()
                                    .map(|g| *g)
                                    .unwrap_or((80, 24));
                                out.extend_from_slice(&encode_naws(cols, rows));
                            }

                            let mut guard = reader_writer.lock().await;
                            if let Some(w) = guard.as_mut() {
                                if let Err(err) = w.write_all(&out).await {
                                    warn!(error = %err, "failed to send telnet IAC response");
                                    break;
                                }
                            }
                        }

                        if !parsed.data.is_empty()
                            && reader_tx.send(SessionEvent::Output(parsed.data)).is_err()
                        {
                            debug!("telnet event receiver dropped; stopping reader task");
                            break;
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "telnet TCP read error");
                        break;
                    }
                }
            }

            if let Ok(mut guard) = reader_state.write() {
                *guard = SessionState::Disconnected;
            }
            let _ = reader_tx.send(SessionEvent::StateChanged(SessionState::Disconnected));
            let _ = reader_tx.send(SessionEvent::Exited(None));
        });

        Ok(Self {
            id,
            state,
            writer,
            size,
            naws_enabled,
            reader_task: Mutex::new(Some(reader_task)),
            events: Mutex::new(Some(rx)),
            tx,
        })
    }
}

#[async_trait]
impl SessionBackend for TelnetBackend {
    fn session_id(&self) -> SessionId {
        self.id
    }

    fn protocol(&self) -> Protocol {
        Protocol::Telnet
    }

    fn state(&self) -> SessionState {
        self.state
            .read()
            .map(|s| s.clone())
            .unwrap_or(SessionState::Disconnected)
    }

    async fn write(&self, data: &[u8]) -> CoreResult<()> {
        let mut guard = self.writer.lock().await;
        let writer = guard.as_mut().ok_or(CoreError::NotConnected)?;
        writer.write_all(data).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        let cols = cols.max(1);
        let rows = rows.max(1);
        if let Ok(mut guard) = self.size.lock() {
            *guard = (cols, rows);
        }

        if self.naws_enabled.load(Ordering::Acquire) {
            let naws = encode_naws(cols, rows);
            let mut guard = self.writer.lock().await;
            if let Some(writer) = guard.as_mut() {
                writer.write_all(&naws).await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }

    async fn close(&self) -> CoreResult<()> {
        if let Ok(mut guard) = self.reader_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        {
            let mut guard = self.writer.lock().await;
            if let Some(mut writer) = guard.take() {
                let _ = writer.shutdown().await;
            }
        }
        if let Ok(mut guard) = self.state.write() {
            if *guard != SessionState::Disconnected {
                *guard = SessionState::Disconnected;
                let _ = self
                    .tx
                    .send(SessionEvent::StateChanged(SessionState::Disconnected));
                let _ = self.tx.send(SessionEvent::Exited(None));
            }
        }
        Ok(())
    }

    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        self.events.lock().ok().and_then(|mut guard| guard.take())
    }
}
