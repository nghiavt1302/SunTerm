//! Additional session protocols: Local PTY, Mosh, Serial/UART, and Telnet.

pub mod local_pty;
pub mod login_script;
pub mod mosh;
pub mod serial;
pub mod telnet;

pub use local_pty::{LocalPtyBackend, LocalPtyConfig};
pub use login_script::{LoginScriptBackend, strip_ansi_escapes};
pub use mosh::{MoshBackend, MoshCliParams, MoshParams, find_mosh_cli, find_mosh_client};
pub use serial::{
    SerialBackend, SerialConfig, SerialDataBits, SerialFlowControl, SerialParity, SerialPortInfo,
    SerialStopBits, list_serial_ports,
};
pub use tc_core::{CoreError, CoreResult, Protocol, SessionBackend, SessionEvent, SessionId, SessionState};
pub use telnet::{
    DO, DONT, IAC, OPT_ECHO, OPT_NAWS, OPT_SGA, SB, SE, TelnetBackend, TelnetConfig,
    TelnetParseResult, TelnetParser, WILL, WONT, encode_naws, parse_telnet_stream,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn local_pty_echo_and_exit() {
        let backend = LocalPtyBackend::spawn_command("/bin/sh", &["-c", "echo hello_pty"], 80, 24)
            .expect("failed to spawn /bin/sh PTY");
        assert_eq!(backend.protocol(), Protocol::Local);

        let mut events = backend.take_events().expect("event stream should be available");
        assert!(backend.take_events().is_none());

        let mut output = Vec::new();
        let mut saw_exit = false;

        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => panic!("timed out waiting for PTY output/exit; output={}", String::from_utf8_lossy(&output)),
                ev = events.recv() => match ev {
                    Some(SessionEvent::Output(chunk)) => output.extend_from_slice(&chunk),
                    Some(SessionEvent::Exited(_)) => {
                        saw_exit = true;
                        break;
                    }
                    Some(SessionEvent::StateChanged(_)) | Some(SessionEvent::TitleChanged(_)) => {}
                    None => break,
                }
            }
        }

        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("hello_pty"), "expected hello_pty in output, got: {text:?}");
        assert!(saw_exit, "expected SessionEvent::Exited");
        assert_eq!(backend.state(), SessionState::Disconnected);
    }

    #[test]
    fn telnet_parser_strips_iac_and_generates_responses() {
        let raw = [
            b'H', b'i', IAC, WILL, 99, // unsupported WILL -> DONT 99
            IAC, DO, 42, // unsupported DO -> WONT 42
            IAC, WILL, OPT_SGA, // supported WILL SGA -> DO SGA
            IAC, DO, OPT_NAWS, // NAWS request -> WILL NAWS + flag
            IAC, IAC, // escaped literal 0xFF
            IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE, // subnegotiation ignored
            b'!',
        ];

        let parsed = parse_telnet_stream(&raw);
        assert_eq!(parsed.data, vec![b'H', b'i', IAC, b'!']);
        assert_eq!(
            parsed.responses,
            vec![
                IAC, DONT, 99,
                IAC, WONT, 42,
                IAC, DO, OPT_SGA,
                IAC, WILL, OPT_NAWS,
            ]
        );
        assert!(parsed.naws_requested);
    }

    #[test]
    fn telnet_parser_handles_split_chunks_and_naws_escaping() {
        let mut parser = TelnetParser::new();
        let part1 = parser.feed(&[b'A', IAC, WILL]);
        assert_eq!(part1.data, b"A");
        assert!(part1.responses.is_empty());

        let part2 = parser.feed(&[55, b'B']);
        assert_eq!(part2.data, b"B");
        assert_eq!(part2.responses, vec![IAC, DONT, 55]);

        let naws = encode_naws(0x00FF, 24);
        assert_eq!(
            naws,
            vec![IAC, SB, OPT_NAWS, 0x00, 0xFF, 0xFF, 0x00, 24, IAC, SE]
        );
    }

    #[test]
    fn list_serial_ports_smoke() {
        let _ports = list_serial_ports();
    }

    #[test]
    fn find_mosh_client_smoke() {
        let _path = find_mosh_client();
    }
}
