use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::oneshot;
use tokio::time::MissedTickBehavior;
use tracing::debug;

use crate::client::SshConnection;

/// Compound POSIX/Linux command used by [`HostMonitor`] to collect CPU, memory,
/// disk, network, and load average metrics in a single SSH exec round-trip.
pub const LINUX_METRICS_CMD: &str = concat!(
    "head -n 1 /proc/stat 2>/dev/null; ",
    "echo \"---MEM---\"; ",
    "grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached):' /proc/meminfo 2>/dev/null; ",
    "echo \"---DISK---\"; ",
    "df -kP / 2>/dev/null | tail -n 1; ",
    "echo \"---NET---\"; ",
    "cat /proc/net/dev 2>/dev/null; ",
    "echo \"---LOAD---\"; ",
    "cat /proc/loadavg 2>/dev/null"
);

/// Snapshot of cumulative CPU jiffies from `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSample {
    pub idle: u64,
    pub total: u64,
}

/// Snapshot of cumulative non-loopback network byte counters from `/proc/net/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSample {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Parsed resource metrics for a remote Linux host.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostMetrics {
    /// CPU utilization percentage in `0.0..=100.0`, computed from the delta of 2 `/proc/stat` samples.
    pub cpu_percent: Option<f32>,
    /// Used RAM in MiB.
    pub mem_used_mb: Option<u64>,
    /// Total RAM in MiB.
    pub mem_total_mb: Option<u64>,
    /// Root filesystem (`/`) used percentage (`0..=100`).
    pub disk_used_percent: Option<u8>,
    /// Receive throughput in bytes/sec across non-loopback interfaces.
    pub net_rx_bps: Option<u64>,
    /// Transmit throughput in bytes/sec across non-loopback interfaces.
    pub net_tx_bps: Option<u64>,
    /// 1m / 5m / 15m load averages from `/proc/loadavg`.
    pub load_avg: Option<String>,
    /// Unix timestamp (seconds) when the sample was parsed.
    pub sampled_at: i64,
}

impl HostMetrics {
    /// Format a concise one-line status bar summary such as:
    /// `"CPU 18% • RAM 4.2/16.0G • Disk 62% • ↓120K/s ↑45K/s"`.
    pub fn format_summary(&self) -> String {
        let mut parts = Vec::with_capacity(4);

        if let Some(cpu) = self.cpu_percent {
            parts.push(format!("CPU {:.0}%", cpu.clamp(0.0, 100.0)));
        }

        if let (Some(used), Some(total)) = (self.mem_used_mb, self.mem_total_mb) {
            if total >= 1024 {
                parts.push(format!(
                    "RAM {:.1}/{:.1}G",
                    used as f64 / 1024.0,
                    total as f64 / 1024.0
                ));
            } else {
                parts.push(format!("RAM {used}/{total}M"));
            }
        }

        if let Some(disk) = self.disk_used_percent {
            parts.push(format!("Disk {disk}%"));
        }

        if let (Some(rx), Some(tx)) = (self.net_rx_bps, self.net_tx_bps) {
            parts.push(format!("↓{} ↑{}", format_rate(rx), format_rate(tx)));
        }

        if parts.is_empty() {
            if let Some(load) = &self.load_avg {
                return format!("Load {load}");
            }
        }

        parts.join(" • ")
    }
}

fn format_rate(bps: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    if bps >= MIB {
        format!("{:.1}M/s", bps as f64 / MIB as f64)
    } else if bps >= KIB {
        format!("{}K/s", bps / KIB)
    } else {
        format!("{bps}B/s")
    }
}

/// Pure parser for the output of [`LINUX_METRICS_CMD`].
///
/// Computes delta CPU percentage from `prev_cpu` and delta network RX/TX bytes/sec
/// from `prev_net` and `elapsed_secs`.
pub fn parse_linux_metrics(
    raw: &str,
    prev_cpu: Option<CpuSample>,
    prev_net: Option<(NetSample, f64)>,
    elapsed_secs: f64,
) -> (HostMetrics, Option<CpuSample>, Option<NetSample>) {
    let mut cpu_sec = String::new();
    let mut mem_sec = String::new();
    let mut disk_sec = String::new();
    let mut net_sec = String::new();
    let mut load_sec = String::new();

    enum Section {
        Cpu,
        Mem,
        Disk,
        Net,
        Load,
    }
    let mut current = Section::Cpu;

    for line in raw.lines() {
        match line.trim() {
            "---MEM---" => {
                current = Section::Mem;
                continue;
            }
            "---DISK---" => {
                current = Section::Disk;
                continue;
            }
            "---NET---" => {
                current = Section::Net;
                continue;
            }
            "---LOAD---" => {
                current = Section::Load;
                continue;
            }
            _ => {}
        }

        let target = match current {
            Section::Cpu => &mut cpu_sec,
            Section::Mem => &mut mem_sec,
            Section::Disk => &mut disk_sec,
            Section::Net => &mut net_sec,
            Section::Load => &mut load_sec,
        };
        target.push_str(line);
        target.push('\n');
    }

    let cur_cpu = parse_proc_stat(&cpu_sec);
    let cpu_percent = match (prev_cpu, cur_cpu) {
        (Some(prev), Some(cur)) => {
            let total_delta = cur.total.saturating_sub(prev.total);
            let idle_delta = cur.idle.saturating_sub(prev.idle);
            if total_delta > 0 {
                let busy = total_delta.saturating_sub(idle_delta);
                let pct = ((busy as f64 / total_delta as f64) * 100.0).clamp(0.0, 100.0);
                Some(pct as f32)
            } else {
                None
            }
        }
        _ => None,
    };

    let (mem_used_mb, mem_total_mb) = parse_proc_meminfo(&mem_sec);
    let disk_used_percent = parse_df_root(&disk_sec);

    let cur_net = parse_proc_net_dev(&net_sec);
    let (net_rx_bps, net_tx_bps) = match (prev_net, cur_net) {
        (Some((prev, prev_dt)), Some(cur)) => {
            let dt = if elapsed_secs > 0.0 {
                elapsed_secs
            } else {
                prev_dt
            };
            if dt > 0.0 {
                let rx_delta = cur.rx_bytes.saturating_sub(prev.rx_bytes);
                let tx_delta = cur.tx_bytes.saturating_sub(prev.tx_bytes);
                (
                    Some((rx_delta as f64 / dt).round() as u64),
                    Some((tx_delta as f64 / dt).round() as u64),
                )
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    };

    let load_avg = parse_proc_loadavg(&load_sec);

    let metrics = HostMetrics {
        cpu_percent,
        mem_used_mb,
        mem_total_mb,
        disk_used_percent,
        net_rx_bps,
        net_tx_bps,
        load_avg,
        sampled_at: Utc::now().timestamp(),
    };

    (metrics, cur_cpu, cur_net)
}

fn parse_proc_stat(section: &str) -> Option<CpuSample> {
    let line = section
        .lines()
        .find(|l| l.trim_start().starts_with("cpu"))?;
    let mut parts = line.split_whitespace();
    let label = parts.next()?;
    if label != "cpu" {
        return None;
    }
    let vals: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    let total = vals.iter().copied().fold(0u64, u64::saturating_add);
    Some(CpuSample { idle, total })
}

fn parse_proc_meminfo(section: &str) -> (Option<u64>, Option<u64>) {
    let mut mem_total: Option<u64> = None;
    let mut mem_available: Option<u64> = None;
    let mut mem_free: Option<u64> = None;
    let mut buffers: Option<u64> = None;
    let mut cached: Option<u64> = None;

    for line in section.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => mem_total = Some(val),
            "MemAvailable:" => mem_available = Some(val),
            "MemFree:" => mem_free = Some(val),
            "Buffers:" => buffers = Some(val),
            "Cached:" => cached = Some(val),
            _ => {}
        }
    }

    let Some(total_kb) = mem_total else {
        return (None, None);
    };
    let used_kb = if let Some(avail_kb) = mem_available {
        Some(total_kb.saturating_sub(avail_kb))
    } else if let Some(free_kb) = mem_free {
        let reclaimable = free_kb
            .saturating_add(buffers.unwrap_or(0))
            .saturating_add(cached.unwrap_or(0));
        Some(total_kb.saturating_sub(reclaimable))
    } else {
        None
    };

    (used_kb.map(|kb| kb / 1024), Some(total_kb / 1024))
}

fn parse_df_root(section: &str) -> Option<u8> {
    let line = section.lines().rev().find(|l| !l.trim().is_empty())?;
    for token in line.split_whitespace() {
        if let Some(num) = token.strip_suffix('%') {
            if let Ok(pct) = num.parse::<u8>() {
                return Some(pct.min(100));
            }
        }
    }
    None
}

fn parse_proc_net_dev(section: &str) -> Option<NetSample> {
    let mut rx_total: u64 = 0;
    let mut tx_total: u64 = 0;
    let mut found = false;

    for line in section.lines() {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0]);
            tx_total = tx_total.saturating_add(cols[8]);
            found = true;
        }
    }

    if found {
        Some(NetSample {
            rx_bytes: rx_total,
            tx_bytes: tx_total,
        })
    } else {
        None
    }
}

fn parse_proc_loadavg(section: &str) -> Option<String> {
    let line = section.lines().find(|l| !l.trim().is_empty())?;
    let parts: Vec<&str> = line.split_whitespace().take(3).collect();
    if parts.len() == 3 {
        Some(parts.join(" "))
    } else {
        None
    }
}

/// Background poller that periodically queries a remote Linux host over an existing
/// [`SshConnection`] and caches the latest [`HostMetrics`].
pub struct HostMonitor {
    latest: Arc<RwLock<Option<HostMetrics>>>,
    stop_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl HostMonitor {
    /// Start polling `conn` every `interval` on `tokio_handle`.
    ///
    /// Stops automatically when [`Self::stop`] is called, when [`HostMonitor`] is dropped,
    /// or when `conn.is_closed()` becomes true.
    pub fn start(
        conn: Arc<SshConnection>,
        interval: Duration,
        tokio_handle: &tokio::runtime::Handle,
    ) -> Self {
        let latest = Arc::new(RwLock::new(None));
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

        let latest_bg = Arc::clone(&latest);
        let poll_interval = if interval.is_zero() {
            Duration::from_secs(3)
        } else {
            interval
        };

        tokio_handle.spawn(async move {
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

            let mut prev_cpu: Option<CpuSample> = None;
            let mut prev_net: Option<(NetSample, f64)> = None;
            let mut last_sample_at: Option<Instant> = None;

            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        break;
                    }
                    _ = ticker.tick() => {
                        if conn.is_closed() {
                            break;
                        }
                        match conn.exec_command(LINUX_METRICS_CMD).await {
                            Ok(raw) => {
                                let now = Instant::now();
                                let elapsed = last_sample_at
                                    .map(|t| now.duration_since(t).as_secs_f64())
                                    .unwrap_or(0.0);
                                last_sample_at = Some(now);

                                let (metrics, next_cpu, next_net) =
                                    parse_linux_metrics(&raw, prev_cpu, prev_net, elapsed);
                                prev_cpu = next_cpu;
                                prev_net = next_net.map(|n| (n, elapsed));

                                let mut guard = latest_bg.write().unwrap_or_else(|e| e.into_inner());
                                *guard = Some(metrics);
                            }
                            Err(err) => {
                                if conn.is_closed() {
                                    break;
                                }
                                debug!("host monitor poll failed: {err}");
                            }
                        }
                    }
                }
            }
        });

        Self {
            latest,
            stop_tx: Mutex::new(Some(stop_tx)),
        }
    }

    /// Return the most recently sampled [`HostMetrics`], if available.
    pub fn latest(&self) -> Option<HostMetrics> {
        self.latest.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Signal the background polling task to stop.
    pub fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for HostMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}
