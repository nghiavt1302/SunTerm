//! OSC 133 shell integration parser and command block tracker.

const DEFAULT_MAX_BLOCKS: usize = 500;
const MAX_OSC_PAYLOAD_BYTES: usize = 256;
const MAX_OSC7_PAYLOAD_BYTES: usize = 1024;

/// Execution status of a shell command delimited by OSC 133 markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStatus {
    Running,
    Succeeded,
    Failed(i32),
}

/// Metadata for a single shell prompt/command/output block tracked via OSC 133.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandBlock {
    pub id: u64,
    pub prompt_line: i64,
    pub command_line: Option<i64>,
    pub output_start_line: Option<i64>,
    pub end_line: Option<i64>,
    pub exit_code: Option<i32>,
    pub status: CommandStatus,
}

/// Semantic shell integration marker extracted from an OSC 133 sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Osc133Marker {
    /// `\x1b]133;A` — start of prompt.
    PromptStart,
    /// `\x1b]133;B` — end of prompt / start of command input.
    CommandStart,
    /// `\x1b]133;C` — start of command output.
    OutputStart,
    /// `\x1b]133;D[;exit_code[;...]]` — end of command with optional exit code.
    CommandFinished(Option<i32>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Idle,
    Esc,
    InOsc,
    OscEsc,
    IgnoreOsc,
    IgnoreOscEsc,
}

/// Stateful byte-stream scanner for OSC 133 sequences (`\x1b]133;...\x07` or `\x1b]133;...\x1b\\`).
///
/// Correctly handles sequences split across arbitrary chunk boundaries and ignores
/// unrelated OSC payloads without unbounded buffering.
#[derive(Debug, Clone)]
pub struct Osc133Parser {
    state: ParserState,
    buf: Vec<u8>,
}

impl Default for Osc133Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc133Parser {
    pub fn new() -> Self {
        Self {
            state: ParserState::Idle,
            buf: Vec::with_capacity(32),
        }
    }

    /// Scan `bytes` and return all completed OSC 133 markers in order.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Osc133Marker> {
        self.advance_with_offsets(bytes)
            .into_iter()
            .map(|(_, marker)| marker)
            .collect()
    }

    /// Scan `bytes` and return `(end_offset, marker)` pairs, where `end_offset` is the
    /// index immediately after the OSC terminator within `bytes`.
    pub fn advance_with_offsets(&mut self, bytes: &[u8]) -> Vec<(usize, Osc133Marker)> {
        let mut out = Vec::new();

        for (idx, &b) in bytes.iter().enumerate() {
            match self.state {
                ParserState::Idle => {
                    if b == 0x1b {
                        self.state = ParserState::Esc;
                    }
                }
                ParserState::Esc => match b {
                    b']' => {
                        self.buf.clear();
                        self.state = ParserState::InOsc;
                    }
                    0x1b => {
                        // Stay in Esc.
                    }
                    _ => {
                        self.state = ParserState::Idle;
                    }
                },
                ParserState::InOsc => match b {
                    0x07 => {
                        if let Some(marker) = parse_payload(&self.buf) {
                            out.push((idx + 1, marker));
                        }
                        self.buf.clear();
                        self.state = ParserState::Idle;
                    }
                    0x1b => {
                        self.state = ParserState::OscEsc;
                    }
                    _ => {
                        self.buf.push(b);
                        if self.buf.len() == 4 && self.buf.as_slice() != b"133;" {
                            self.buf.clear();
                            self.state = ParserState::IgnoreOsc;
                        } else if self.buf.len() > MAX_OSC_PAYLOAD_BYTES {
                            self.buf.clear();
                            self.state = ParserState::IgnoreOsc;
                        }
                    }
                },
                ParserState::OscEsc => match b {
                    b'\\' => {
                        if let Some(marker) = parse_payload(&self.buf) {
                            out.push((idx + 1, marker));
                        }
                        self.buf.clear();
                        self.state = ParserState::Idle;
                    }
                    b']' => {
                        self.buf.clear();
                        self.state = ParserState::InOsc;
                    }
                    0x1b => {
                        // Stay in OscEsc.
                    }
                    _ => {
                        self.buf.clear();
                        self.state = ParserState::Idle;
                    }
                },
                ParserState::IgnoreOsc => match b {
                    0x07 => {
                        self.state = ParserState::Idle;
                    }
                    0x1b => {
                        self.state = ParserState::IgnoreOscEsc;
                    }
                    _ => {}
                },
                ParserState::IgnoreOscEsc => match b {
                    b'\\' => {
                        self.state = ParserState::Idle;
                    }
                    b']' => {
                        self.buf.clear();
                        self.state = ParserState::InOsc;
                    }
                    0x1b => {
                        // Stay in IgnoreOscEsc.
                    }
                    _ => {
                        self.state = ParserState::Idle;
                    }
                },
            }
        }

        out
    }
}

fn parse_payload(payload: &[u8]) -> Option<Osc133Marker> {
    let rest = payload.strip_prefix(b"133;")?;
    let text = std::str::from_utf8(rest).ok()?;
    let mut parts = text.split(';');
    let kind = parts.next()?;

    match kind {
        "A" => Some(Osc133Marker::PromptStart),
        "B" => Some(Osc133Marker::CommandStart),
        "C" => Some(Osc133Marker::OutputStart),
        "D" => {
            let exit_code = parts.next().and_then(|s| s.parse::<i32>().ok());
            Some(Osc133Marker::CommandFinished(exit_code))
        }
        _ => None,
    }
}

/// Tracks recent OSC 133 `CommandBlock` entries indexed by absolute terminal line.
#[derive(Debug, Clone)]
pub struct Osc133Tracker {
    blocks: Vec<CommandBlock>,
    next_id: u64,
    max_blocks: usize,
}

impl Default for Osc133Tracker {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_BLOCKS)
    }
}

impl Osc133Tracker {
    pub fn new(max_blocks: usize) -> Self {
        Self {
            blocks: Vec::new(),
            next_id: 1,
            max_blocks: max_blocks.max(1),
        }
    }

    /// Record an OSC 133 marker occurring at `abs_line` (`history_size + grid_line`).
    pub fn record(&mut self, marker: Osc133Marker, abs_line: i64) {
        match marker {
            Osc133Marker::PromptStart => {
                let id = self.next_id;
                self.next_id += 1;
                self.blocks.push(CommandBlock {
                    id,
                    prompt_line: abs_line,
                    command_line: None,
                    output_start_line: None,
                    end_line: None,
                    exit_code: None,
                    status: CommandStatus::Running,
                });
                if self.blocks.len() > self.max_blocks {
                    let overflow = self.blocks.len() - self.max_blocks;
                    self.blocks.drain(0..overflow);
                }
            }
            Osc133Marker::CommandStart => {
                if let Some(last) = self.blocks.last_mut() {
                    last.command_line = Some(abs_line);
                }
            }
            Osc133Marker::OutputStart => {
                if let Some(last) = self.blocks.last_mut() {
                    last.output_start_line = Some(abs_line);
                }
            }
            Osc133Marker::CommandFinished(exit_code) => {
                if let Some(last) = self.blocks.last_mut() {
                    last.end_line = Some(abs_line);
                    last.exit_code = exit_code;
                    last.status = match exit_code {
                        Some(0) | None => CommandStatus::Succeeded,
                        Some(code) => CommandStatus::Failed(code),
                    };
                }
            }
        }
    }

    /// All currently tracked command blocks, oldest first.
    pub fn blocks(&self) -> &[CommandBlock] {
        &self.blocks
    }

    /// Status of the most recent command block whose prompt starts on `abs_line`.
    pub fn status_for_line(&self, abs_line: i64) -> Option<CommandStatus> {
        self.blocks
            .iter()
            .rev()
            .find(|b| b.prompt_line == abs_line)
            .map(|b| b.status)
    }
}

/// Stateful byte-stream scanner for OSC 7 current working directory sequences
/// (`\x1b]7;file://<host>/<path>\x07` or `\x1b]7;file://<host>/<path>\x1b\\`).
///
/// Handles sequences split across arbitrary byte chunks and ignores unrelated OSC
/// payloads safely with a bounded buffer (`MAX_OSC7_PAYLOAD_BYTES = 1024`).
#[derive(Debug, Clone)]
pub struct Osc7Parser {
    state: ParserState,
    buf: Vec<u8>,
}

impl Default for Osc7Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc7Parser {
    pub fn new() -> Self {
        Self {
            state: ParserState::Idle,
            buf: Vec::with_capacity(64),
        }
    }

    /// Scan `bytes` and return the latest parsed CWD path if one or more OSC 7
    /// sequences completed within this chunk.
    pub fn push(&mut self, bytes: &[u8]) -> Option<String> {
        let mut latest: Option<String> = None;

        for &b in bytes {
            match self.state {
                ParserState::Idle => {
                    if b == 0x1b {
                        self.state = ParserState::Esc;
                    }
                }
                ParserState::Esc => match b {
                    b']' => {
                        self.buf.clear();
                        self.state = ParserState::InOsc;
                    }
                    0x1b => {
                        // Stay in Esc.
                    }
                    _ => {
                        self.state = ParserState::Idle;
                    }
                },
                ParserState::InOsc => match b {
                    0x07 => {
                        if let Some(path) = parse_osc7_payload(&self.buf) {
                            latest = Some(path);
                        }
                        self.buf.clear();
                        self.state = ParserState::Idle;
                    }
                    0x1b => {
                        self.state = ParserState::OscEsc;
                    }
                    _ => {
                        self.buf.push(b);
                        if self.buf.len() == 2 && self.buf.as_slice() != b"7;" {
                            self.buf.clear();
                            self.state = ParserState::IgnoreOsc;
                        } else if self.buf.len() > MAX_OSC7_PAYLOAD_BYTES {
                            self.buf.clear();
                            self.state = ParserState::IgnoreOsc;
                        }
                    }
                },
                ParserState::OscEsc => match b {
                    b'\\' => {
                        if let Some(path) = parse_osc7_payload(&self.buf) {
                            latest = Some(path);
                        }
                        self.buf.clear();
                        self.state = ParserState::Idle;
                    }
                    b']' => {
                        self.buf.clear();
                        self.state = ParserState::InOsc;
                    }
                    0x1b => {
                        // Stay in OscEsc.
                    }
                    _ => {
                        self.buf.clear();
                        self.state = ParserState::Idle;
                    }
                },
                ParserState::IgnoreOsc => match b {
                    0x07 => {
                        self.state = ParserState::Idle;
                    }
                    0x1b => {
                        self.state = ParserState::IgnoreOscEsc;
                    }
                    _ => {}
                },
                ParserState::IgnoreOscEsc => match b {
                    b'\\' => {
                        self.state = ParserState::Idle;
                    }
                    b']' => {
                        self.buf.clear();
                        self.state = ParserState::InOsc;
                    }
                    0x1b => {
                        // Stay in IgnoreOscEsc.
                    }
                    _ => {
                        self.state = ParserState::Idle;
                    }
                },
            }
        }

        latest
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn parse_osc7_payload(payload: &[u8]) -> Option<String> {
    let rest = payload.strip_prefix(b"7;")?;
    let uri = std::str::from_utf8(rest).ok()?;
    let after_scheme = uri.strip_prefix("file://")?;
    let slash_idx = after_scheme.find('/')?;
    let raw_path = &after_scheme[slash_idx..];
    let decoded = percent_decode_utf8(raw_path)?;
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}
