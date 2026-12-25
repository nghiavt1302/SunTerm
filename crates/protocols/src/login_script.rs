//! Automated expect/send login script wrapper for any `SessionBackend`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use tc_core::{CoreResult, LoginScriptStep, Protocol, SessionBackend, SessionEvent, SessionId, SessionState};
use tokio::sync::mpsc;

const MAX_ROLLING_BUFFER_BYTES: usize = 8 * 1024;

/// Strip standard ANSI escape sequences (CSI, OSC, and simple 2-byte ESC sequences)
/// so substring and regex matching in login scripts never break on terminal formatting.
pub fn strip_ansi_escapes(input: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b\].*?(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[a-zA-Z]|\x1b.")
            .expect("ANSI escape regex must be valid")
    });
    re.replace_all(input, "").into_owned()
}

/// Wraps a `SessionBackend` to run automated expect/send login script steps
/// while forwarding all session events immediately to the consumer.
pub struct LoginScriptBackend {
    inner: Arc<dyn SessionBackend>,
    cancelled: Arc<AtomicBool>,
    events_rx: Mutex<Option<mpsc::UnboundedReceiver<SessionEvent>>>,
}

impl LoginScriptBackend {
    /// Wrap `inner` with automated login script execution on `tokio_handle`.
    ///
    /// Returns `inner` unchanged if `steps` is empty.
    pub fn wrap(
        inner: Arc<dyn SessionBackend>,
        steps: Vec<LoginScriptStep>,
        tokio_handle: &tokio::runtime::Handle,
    ) -> Arc<dyn SessionBackend> {
        if steps.is_empty() {
            return inner;
        }

        let Some(inner_rx) = inner.take_events() else {
            tracing::warn!(
                session_id = %inner.session_id(),
                "LoginScriptBackend::wrap called after events were already taken"
            );
            return inner;
        };

        let (tx, rx) = mpsc::unbounded_channel();
        let cancelled = Arc::new(AtomicBool::new(false));

        let inner_clone = Arc::clone(&inner);
        let cancelled_clone = Arc::clone(&cancelled);
        tokio_handle.spawn(run_login_script_loop(
            inner_clone,
            inner_rx,
            tx,
            steps,
            cancelled_clone,
        ));

        Arc::new(Self {
            inner,
            cancelled,
            events_rx: Mutex::new(Some(rx)),
        })
    }
}

#[async_trait]
impl SessionBackend for LoginScriptBackend {
    fn session_id(&self) -> SessionId {
        self.inner.session_id()
    }

    fn protocol(&self) -> Protocol {
        self.inner.protocol()
    }

    fn state(&self) -> SessionState {
        self.inner.state()
    }

    async fn write(&self, data: &[u8]) -> CoreResult<()> {
        // Manual user input cancels any remaining automated login steps.
        self.cancelled.store(true, Ordering::Relaxed);
        self.inner.write(data).await
    }

    async fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        self.inner.resize(cols, rows).await
    }

    async fn close(&self) -> CoreResult<()> {
        self.cancelled.store(true, Ordering::Relaxed);
        self.inner.close().await
    }

    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        self.events_rx.lock().ok().and_then(|mut guard| guard.take())
    }
}

enum CompiledMatcher {
    Immediate,
    Substring(String),
    Regex(Regex),
}

impl CompiledMatcher {
    fn compile(step: &LoginScriptStep) -> Result<Self, regex::Error> {
        if step.expect.is_empty() {
            Ok(Self::Immediate)
        } else if step.is_regex {
            Ok(Self::Regex(Regex::new(&step.expect)?))
        } else {
            Ok(Self::Substring(step.expect.clone()))
        }
    }

    fn match_end(&self, buffer: &str) -> Option<usize> {
        match self {
            Self::Immediate => Some(0),
            Self::Substring(needle) => buffer.find(needle).map(|pos| pos + needle.len()),
            Self::Regex(re) => re.find(buffer).map(|m| m.end()),
        }
    }
}

fn build_payload(step: &LoginScriptStep) -> Vec<u8> {
    let mut payload = step.send.clone();
    if step.append_newline {
        payload.push('\r');
    }
    payload.into_bytes()
}

fn append_to_rolling_buffer(buffer: &mut String, chunk: &str) {
    buffer.push_str(chunk);
    if buffer.len() > MAX_ROLLING_BUFFER_BYTES {
        let mut excess = buffer.len() - MAX_ROLLING_BUFFER_BYTES;
        while !buffer.is_char_boundary(excess) {
            excess += 1;
        }
        buffer.drain(..excess);
    }
}

async fn run_login_script_loop(
    inner: Arc<dyn SessionBackend>,
    mut inner_rx: mpsc::UnboundedReceiver<SessionEvent>,
    out_tx: mpsc::UnboundedSender<SessionEvent>,
    steps: Vec<LoginScriptStep>,
    cancelled: Arc<AtomicBool>,
) {
    let mut step_idx = 0usize;
    let mut active = !steps.is_empty();
    let mut rolling_buf = String::new();
    let mut current_matcher: Option<CompiledMatcher> = None;
    let mut step_deadline = Box::pin(tokio::time::sleep(Duration::from_secs(
        steps.first().map(|s| s.timeout_secs.max(1)).unwrap_or(1),
    )));

    let prepare_step = |idx: usize,
                        steps: &[LoginScriptStep],
                        session_id: SessionId|
     -> Option<(CompiledMatcher, Duration)> {
        let step = steps.get(idx)?;
        match CompiledMatcher::compile(step) {
            Ok(matcher) => Some((matcher, Duration::from_secs(step.timeout_secs.max(1)))),
            Err(err) => {
                tracing::warn!(
                    session_id = %session_id,
                    step_index = idx,
                    pattern = %step.expect,
                    error = %err,
                    "Invalid regex in login script step; stopping script"
                );
                None
            }
        }
    };

    if active {
        match prepare_step(step_idx, &steps, inner.session_id()) {
            Some((matcher, timeout)) => {
                current_matcher = Some(matcher);
                step_deadline.as_mut().reset(tokio::time::Instant::now() + timeout);
            }
            None => active = false,
        }
    }

    // Drain any leading steps with empty `expect` immediately.
    while active && !cancelled.load(Ordering::Relaxed) {
        if let Some(CompiledMatcher::Immediate) = current_matcher.as_ref() {
            let payload = build_payload(&steps[step_idx]);
            if let Err(err) = inner.write(&payload).await {
                tracing::warn!(
                    session_id = %inner.session_id(),
                    step_index = step_idx,
                    error = %err,
                    "Failed to send login script step; stopping script"
                );
                active = false;
                break;
            }
            step_idx += 1;
            match prepare_step(step_idx, &steps, inner.session_id()) {
                Some((matcher, timeout)) => {
                    current_matcher = Some(matcher);
                    step_deadline.as_mut().reset(tokio::time::Instant::now() + timeout);
                }
                None => {
                    active = false;
                    current_matcher = None;
                }
            }
        } else {
            break;
        }
    }

    loop {
        if active && cancelled.load(Ordering::Relaxed) {
            tracing::debug!(
                session_id = %inner.session_id(),
                step_index = step_idx,
                "Login script cancelled by manual user input"
            );
            active = false;
            current_matcher = None;
        }

        if active {
            tokio::select! {
                ev = inner_rx.recv() => {
                    let Some(event) = ev else {
                        break;
                    };

                    // Always forward immediately with zero delay.
                    let is_output = matches!(&event, SessionEvent::Output(_));
                    if is_output {
                        if let SessionEvent::Output(ref bytes) = event {
                            let text = String::from_utf8_lossy(bytes);
                            let cleaned = strip_ansi_escapes(&text);
                            append_to_rolling_buffer(&mut rolling_buf, &cleaned);
                        }
                    }

                    if out_tx.send(event).is_err() {
                        // Consumer dropped receiver; stop forwarding.
                        break;
                    }

                    if !is_output {
                        continue;
                    }

                    // Try advancing through matching step(s).
                    while active && !cancelled.load(Ordering::Relaxed) {
                        let Some(matcher) = current_matcher.as_ref() else {
                            active = false;
                            break;
                        };
                        let Some(end_pos) = matcher.match_end(&rolling_buf) else {
                            break;
                        };

                        if end_pos > 0 {
                            rolling_buf.drain(..end_pos);
                        }

                        let payload = build_payload(&steps[step_idx]);
                        if let Err(err) = inner.write(&payload).await {
                            tracing::warn!(
                                session_id = %inner.session_id(),
                                step_index = step_idx,
                                error = %err,
                                "Failed to send login script step; stopping script"
                            );
                            active = false;
                            current_matcher = None;
                            break;
                        }

                        step_idx += 1;
                        match prepare_step(step_idx, &steps, inner.session_id()) {
                            Some((next_matcher, timeout)) => {
                                current_matcher = Some(next_matcher);
                                step_deadline
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + timeout);
                            }
                            None => {
                                active = false;
                                current_matcher = None;
                            }
                        }
                    }
                }
                _ = &mut step_deadline => {
                    tracing::warn!(
                        session_id = %inner.session_id(),
                        step_index = step_idx,
                        expect = %steps[step_idx].expect,
                        timeout_secs = steps[step_idx].timeout_secs.max(1),
                        "Login script step timed out; stopping script without closing session"
                    );
                    active = false;
                    current_matcher = None;
                }
            }
        } else {
            let Some(event) = inner_rx.recv().await else {
                break;
            };
            if out_tx.send(event).is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct MockBackend {
        id: SessionId,
        protocol: Protocol,
        events_rx: Mutex<Option<mpsc::UnboundedReceiver<SessionEvent>>>,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        write_count: Arc<AtomicUsize>,
    }

    impl MockBackend {
        fn new() -> (Arc<Self>, mpsc::UnboundedSender<SessionEvent>, Arc<Mutex<Vec<Vec<u8>>>>) {
            let (tx, rx) = mpsc::unbounded_channel();
            let writes = Arc::new(Mutex::new(Vec::new()));
            let backend = Arc::new(Self {
                id: SessionId::new(),
                protocol: Protocol::Ssh,
                events_rx: Mutex::new(Some(rx)),
                writes: Arc::clone(&writes),
                write_count: Arc::new(AtomicUsize::new(0)),
            });
            (backend, tx, writes)
        }
    }

    #[async_trait]
    impl SessionBackend for MockBackend {
        fn session_id(&self) -> SessionId {
            self.id
        }

        fn protocol(&self) -> Protocol {
            self.protocol
        }

        fn state(&self) -> SessionState {
            SessionState::Connected
        }

        async fn write(&self, data: &[u8]) -> CoreResult<()> {
            self.writes.lock().unwrap().push(data.to_vec());
            self.write_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn resize(&self, _cols: u16, _rows: u16) -> CoreResult<()> {
            Ok(())
        }

        async fn close(&self) -> CoreResult<()> {
            Ok(())
        }

        fn take_events(&self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
            self.events_rx.lock().unwrap().take()
        }
    }

    async fn wait_for_writes(writes: &Arc<Mutex<Vec<Vec<u8>>>>, expected: usize) -> Vec<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            {
                let guard = writes.lock().unwrap();
                if guard.len() >= expected {
                    return guard.clone();
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {expected} writes; got {}",
                writes.lock().unwrap().len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn strip_ansi_escapes_removes_csi_osc_and_simple_esc() {
        let input = "\x1b]0;my terminal title\x07\x1b[1;32muser@host\x1b[0m:\x1b[34m~\x1b[0m$ \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\x1b=";
        assert_eq!(strip_ansi_escapes(input), "user@host:~$ link");
    }

    #[tokio::test]
    async fn wrap_returns_inner_when_steps_empty() {
        let (mock, _tx, _writes) = MockBackend::new();
        let inner: Arc<dyn SessionBackend> = mock;
        let wrapped = LoginScriptBackend::wrap(
            Arc::clone(&inner),
            Vec::new(),
            &tokio::runtime::Handle::current(),
        );
        assert!(Arc::ptr_eq(&inner, &wrapped));
    }

    #[tokio::test]
    async fn multi_step_substring_with_ansi_and_regex() {
        let (mock, tx, writes) = MockBackend::new();
        let steps = vec![
            LoginScriptStep {
                expect: "Username:".into(),
                send: "admin".into(),
                is_regex: false,
                append_newline: true,
                timeout_secs: 5,
            },
            LoginScriptStep {
                expect: r"Pass(word|phrase)\s*:".into(),
                send: "s3cr3t".into(),
                is_regex: true,
                append_newline: false,
                timeout_secs: 5,
            },
        ];

        let wrapped = LoginScriptBackend::wrap(
            mock,
            steps,
            &tokio::runtime::Handle::current(),
        );
        let mut rx = wrapped.take_events().expect("receiver should exist");

        // Send prompt split with ANSI color codes inside "Username:".
        let prompt1 = b"\x1b]0;Login\x07\x1b[32mUser\x1b[0mname:".to_vec();
        tx.send(SessionEvent::Output(prompt1.clone())).unwrap();
        assert_eq!(rx.recv().await, Some(SessionEvent::Output(prompt1)));

        let got1 = wait_for_writes(&writes, 1).await;
        assert_eq!(got1, vec![b"admin\r".to_vec()]);

        // Send second prompt matched by regex.
        let prompt2 = b"Enter \x1b[1mPassphrase :\x1b[0m ".to_vec();
        tx.send(SessionEvent::Output(prompt2.clone())).unwrap();
        assert_eq!(rx.recv().await, Some(SessionEvent::Output(prompt2)));

        let got2 = wait_for_writes(&writes, 2).await;
        assert_eq!(got2, vec![b"admin\r".to_vec(), b"s3cr3t".to_vec()]);
    }

    #[tokio::test]
    async fn step_timeout_stops_automation_but_keeps_forwarding() {
        let (mock, tx, writes) = MockBackend::new();
        let steps = vec![LoginScriptStep {
            expect: "never-appears".into(),
            send: "boom".into(),
            is_regex: false,
            append_newline: true,
            timeout_secs: 1,
        }];

        let wrapped = LoginScriptBackend::wrap(
            mock,
            steps,
            &tokio::runtime::Handle::current(),
        );
        let mut rx = wrapped.take_events().expect("receiver should exist");

        // Wait past the 1s step timeout.
        tokio::time::sleep(Duration::from_millis(1200)).await;

        // Sending matching text after timeout should NOT trigger automated write,
        // and output must still be forwarded to the consumer.
        let late_prompt = b"never-appears".to_vec();
        tx.send(SessionEvent::Output(late_prompt.clone())).unwrap();
        assert_eq!(rx.recv().await, Some(SessionEvent::Output(late_prompt)));

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(writes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn manual_write_cancels_remaining_steps() {
        let (mock, tx, writes) = MockBackend::new();
        let steps = vec![
            LoginScriptStep {
                expect: "First:".into(),
                send: "one".into(),
                is_regex: false,
                append_newline: true,
                timeout_secs: 5,
            },
            LoginScriptStep {
                expect: "Second:".into(),
                send: "two".into(),
                is_regex: false,
                append_newline: true,
                timeout_secs: 5,
            },
        ];

        let wrapped = LoginScriptBackend::wrap(
            mock,
            steps,
            &tokio::runtime::Handle::current(),
        );
        let mut rx = wrapped.take_events().expect("receiver should exist");

        // Trigger first step.
        tx.send(SessionEvent::Output(b"First:".to_vec())).unwrap();
        let _ = rx.recv().await;
        let got = wait_for_writes(&writes, 1).await;
        assert_eq!(got, vec![b"one\r".to_vec()]);

        // User types manually -> cancels step 2.
        wrapped.write(b"manual").await.unwrap();
        let got = wait_for_writes(&writes, 2).await;
        assert_eq!(got, vec![b"one\r".to_vec(), b"manual".to_vec()]);

        // Now send "Second:" -> must NOT trigger automated "two\r".
        tx.send(SessionEvent::Output(b"Second:".to_vec())).unwrap();
        assert_eq!(
            rx.recv().await,
            Some(SessionEvent::Output(b"Second:".to_vec()))
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(writes.lock().unwrap().len(), 2);
    }
}
