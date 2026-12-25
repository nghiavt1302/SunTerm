use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use serialport::{DataBits, FlowControl, Parity, SerialPortType, StopBits};
use tc_core::{CoreError, CoreResult, Protocol, SessionBackend, SessionEvent, SessionId, SessionState};
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use tokio_serial::{SerialPortBuilderExt, SerialStream};
use tracing::{debug, warn};

const READ_BUFFER_SIZE: usize = 1024;

/// Metadata describing a discovered serial port device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialPortInfo {
    pub port_name: String,
    pub port_type: String,
    pub description: Option<String>,
}

/// Enumerate available serial ports on the system.
pub fn list_serial_ports() -> CoreResult<Vec<SerialPortInfo>> {
    let ports = serialport::available_ports()
        .map_err(|e| CoreError::Protocol(format!("failed to enumerate serial ports: {e}")))?;

    Ok(ports
        .into_iter()
        .map(|p| {
            let (port_type, description) = match p.port_type {
                SerialPortType::UsbPort(info) => (
                    "USB".to_string(),
                    info.product.or(info.manufacturer),
                ),
                SerialPortType::BluetoothPort => ("Bluetooth".to_string(), None),
                SerialPortType::PciPort => ("PCI".to_string(), None),
                SerialPortType::Unknown => ("Unknown".to_string(), None),
            };
            SerialPortInfo {
                port_name: p.port_name,
                port_type,
                description,
            }
        })
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SerialDataBits {
    Five,
    Six,
    Seven,
    #[default]
    Eight,
}

impl From<SerialDataBits> for DataBits {
    fn from(value: SerialDataBits) -> Self {
        match value {
            SerialDataBits::Five => DataBits::Five,
            SerialDataBits::Six => DataBits::Six,
            SerialDataBits::Seven => DataBits::Seven,
            SerialDataBits::Eight => DataBits::Eight,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SerialParity {
    #[default]
    None,
    Odd,
    Even,
}

impl From<SerialParity> for Parity {
    fn from(value: SerialParity) -> Self {
        match value {
            SerialParity::None => Parity::None,
            SerialParity::Odd => Parity::Odd,
            SerialParity::Even => Parity::Even,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SerialStopBits {
    #[default]
    One,
    Two,
}

impl From<SerialStopBits> for StopBits {
    fn from(value: SerialStopBits) -> Self {
        match value {
            SerialStopBits::One => StopBits::One,
            SerialStopBits::Two => StopBits::Two,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SerialFlowControl {
    #[default]
    None,
    Software,
    Hardware,
}

impl From<SerialFlowControl> for FlowControl {
    fn from(value: SerialFlowControl) -> Self {
        match value {
            SerialFlowControl::None => FlowControl::None,
            SerialFlowControl::Software => FlowControl::Software,
            SerialFlowControl::Hardware => FlowControl::Hardware,
        }
    }
}

/// Configuration for opening a Serial / UART session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialConfig {
    pub path: String,
    pub baud_rate: u32,
    pub data_bits: SerialDataBits,
    pub parity: SerialParity,
    pub stop_bits: SerialStopBits,
    pub flow_control: SerialFlowControl,
}

impl SerialConfig {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            baud_rate: 115_200,
            data_bits: SerialDataBits::default(),
            parity: SerialParity::default(),
            stop_bits: SerialStopBits::default(),
            flow_control: SerialFlowControl::default(),
        }
    }
}

/// Async Serial/UART session backend powered by `tokio-serial`.
pub struct SerialBackend {
    id: SessionId,
    state: Arc<RwLock<SessionState>>,
    writer: Arc<AsyncMutex<Option<WriteHalf<SerialStream>>>>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    events: Mutex<Option<mpsc::UnboundedReceiver<SessionEvent>>>,
    tx: mpsc::UnboundedSender<SessionEvent>,
}

impl SerialBackend {
    /// Open a serial device (e.g., `/dev/cu.usbserial-*`).
    /// Must be called from within a Tokio runtime context.
    pub async fn open(config: SerialConfig) -> CoreResult<Self> {
        if config.path.is_empty() {
            return Err(CoreError::InvalidTarget("serial device path cannot be empty".to_string()));
        }

        let stream = tokio_serial::new(&config.path, config.baud_rate)
            .data_bits(config.data_bits.into())
            .parity(config.parity.into())
            .stop_bits(config.stop_bits.into())
            .flow_control(config.flow_control.into())
            .open_native_async()
            .map_err(|e| CoreError::Protocol(format!("failed to open serial port '{}': {e}", config.path)))?;

        let (mut reader, writer) = tokio::io::split(stream);

        let id = SessionId::new();
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(RwLock::new(SessionState::Connected));

        let _ = tx.send(SessionEvent::StateChanged(SessionState::Connected));

        let reader_tx = tx.clone();
        let reader_state = Arc::clone(&state);

        let reader_task = tokio::spawn(async move {
            let mut buf = [0u8; READ_BUFFER_SIZE];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => {
                        debug!("serial reader reached EOF");
                        break;
                    }
                    Ok(n) => {
                        if reader_tx
                            .send(SessionEvent::Output(buf[..n].to_vec()))
                            .is_err()
                        {
                            debug!("serial event receiver dropped; stopping reader task");
                            break;
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "serial reader error");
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
            writer: Arc::new(AsyncMutex::new(Some(writer))),
            reader_task: Mutex::new(Some(reader_task)),
            events: Mutex::new(Some(rx)),
            tx,
        })
    }
}

#[async_trait]
impl SessionBackend for SerialBackend {
    fn session_id(&self) -> SessionId {
        self.id
    }

    fn protocol(&self) -> Protocol {
        Protocol::Serial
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

    async fn resize(&self, _cols: u16, _rows: u16) -> CoreResult<()> {
        // Serial lines do not carry terminal window size signaling.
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
            guard.take();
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
