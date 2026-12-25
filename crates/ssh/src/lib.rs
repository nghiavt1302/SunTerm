//! SSH client engine powered by `russh` (Auth, ProxyJump, Port Forwarding, Known Hosts).

pub mod auth;
pub mod client;
pub mod error;
pub mod forward;
pub mod known_hosts;
pub mod monitor;
pub mod pool;

pub use auth::{
    compute_openssh_pubkey_fingerprint, compute_private_key_fingerprint,
    compute_public_key_fingerprint, generate_ed25519_keypair, KeyboardInteractiveCallback,
    KeyboardInteractivePrompt, KeyboardInteractiveRequest, SshAuth,
};
pub use client::{
    RemoteForwardRegistry, RemoteForwardTarget, SshClientHandler, SshConnectConfig, SshConnection,
    SshSessionBackend,
};
pub use error::{SshError, SshResult};
pub use forward::{
    parse_socks5_request, ActiveTunnel, PortForwardManager, Socks5Request, TunnelInfo,
    TunnelStatus,
};
pub use known_hosts::{
    AcceptAllHostKeyVerifier, HostKeyChallenge, HostKeyDecision, HostKeyPromptFn, HostKeyVerifier,
    RejectAllHostKeyVerifier, VaultHostKeyVerifier,
};
pub use monitor::{
    parse_linux_metrics, CpuSample, HostMetrics, HostMonitor, NetSample, LINUX_METRICS_CMD,
};
pub use pool::SshConnectionPool;
pub use tc_core::{CoreError, CoreResult, Protocol, SessionBackend, SessionId};
pub use tc_vault::VaultStatus;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tc_vault::Vault;

    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_vault_path() -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!("tc_ssh_test_{}_{}", std::process::id(), n))
            .join("vault.db")
    }

    #[test]
    fn ed25519_keygen_and_fingerprint_roundtrip() {
        let (pub_openssh, priv_pem, fp) =
            generate_ed25519_keypair("deploy@terminalclient").expect("generate ed25519 keypair");

        assert!(pub_openssh.starts_with("ssh-ed25519 "));
        assert!(pub_openssh.ends_with("deploy@terminalclient"));
        assert!(priv_pem.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(fp.starts_with("SHA256:"));
        // SHA-256 is 32 bytes -> 43 base64 chars without padding.
        assert_eq!(fp.len(), "SHA256:".len() + 43);

        let fp_from_pub =
            compute_openssh_pubkey_fingerprint(&pub_openssh).expect("pubkey fingerprint");
        let fp_from_priv =
            compute_private_key_fingerprint(&priv_pem, None).expect("privkey fingerprint");

        assert_eq!(fp, fp_from_pub);
        assert_eq!(fp, fp_from_priv);
    }

    #[test]
    fn socks5_request_parser_ipv4_domain_ipv6_and_errors() {
        // IPv4: 127.0.0.1:8080
        let ipv4_req = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90];
        let parsed = parse_socks5_request(&ipv4_req).expect("parse ipv4");
        assert_eq!(
            parsed,
            Socks5Request {
                host: "127.0.0.1".into(),
                port: 8080,
            }
        );

        // Domain: example.com:443
        let mut domain_req = vec![0x05, 0x01, 0x00, 0x03, 11];
        domain_req.extend_from_slice(b"example.com");
        domain_req.extend_from_slice(&443u16.to_be_bytes());
        let parsed = parse_socks5_request(&domain_req).expect("parse domain");
        assert_eq!(
            parsed,
            Socks5Request {
                host: "example.com".into(),
                port: 443,
            }
        );

        // IPv6: ::1:22
        let mut ipv6_req = vec![0x05, 0x01, 0x00, 0x04];
        ipv6_req.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ipv6_req.extend_from_slice(&22u16.to_be_bytes());
        let parsed = parse_socks5_request(&ipv6_req).expect("parse ipv6");
        assert_eq!(
            parsed,
            Socks5Request {
                host: "::1".into(),
                port: 22,
            }
        );

        // Unsupported version
        assert!(parse_socks5_request(&[0x04, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 80]).is_err());
        // Unsupported command (BIND = 0x02)
        assert!(parse_socks5_request(&[0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0, 80]).is_err());
        // Unsupported ATYP
        assert!(parse_socks5_request(&[0x05, 0x01, 0x00, 0x09, 1, 2, 3, 4, 0, 80]).is_err());
        // Truncated
        assert!(parse_socks5_request(&[0x05, 0x01]).is_err());
    }

    #[tokio::test]
    async fn tofu_vault_host_key_verifier_flow() {
        let db_path = temp_vault_path();
        let vault = Arc::new(Vault::open(&db_path).expect("open vault"));
        vault.initialize("test-master-pw").expect("init vault");

        let prompt_count = Arc::new(AtomicUsize::new(0));
        let last_previous_fp: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let next_decision = Arc::new(Mutex::new(HostKeyDecision::AcceptAndTrust));

        let prompt_count_cb = prompt_count.clone();
        let last_prev_cb = last_previous_fp.clone();
        let next_decision_cb = next_decision.clone();

        let verifier = VaultHostKeyVerifier::new(
            vault.clone(),
            Arc::new(move |challenge| {
                prompt_count_cb.fetch_add(1, Ordering::SeqCst);
                *last_prev_cb.lock().unwrap() = challenge.previous_fingerprint.clone();
                let decision = *next_decision_cb.lock().unwrap();
                Box::pin(async move { decision })
            }),
        );

        let challenge_v1 = HostKeyChallenge {
            hostname: "prod.example.com".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            fingerprint: "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...".into(),
            previous_fingerprint: None,
        };

        // 1. First connection: unknown host -> prompts user, AcceptAndTrust saves it.
        let decision = verifier.verify(challenge_v1.clone()).await.unwrap();
        assert_eq!(decision, HostKeyDecision::AcceptAndTrust);
        assert_eq!(prompt_count.load(Ordering::SeqCst), 1);
        assert_eq!(*last_previous_fp.lock().unwrap(), None);

        // 2. Second connection with same fingerprint: auto-accepted without prompting.
        let decision = verifier.verify(challenge_v1.clone()).await.unwrap();
        assert_eq!(decision, HostKeyDecision::AcceptOnce);
        assert_eq!(prompt_count.load(Ordering::SeqCst), 1);

        // 3. Third connection with CHANGED fingerprint: prompts user with previous_fingerprint set.
        *next_decision.lock().unwrap() = HostKeyDecision::Reject;
        let mut challenge_v2 = challenge_v1.clone();
        challenge_v2.fingerprint = "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
        let decision = verifier.verify(challenge_v2).await.unwrap();
        assert_eq!(decision, HostKeyDecision::Reject);
        assert_eq!(prompt_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            *last_previous_fp.lock().unwrap(),
            Some(challenge_v1.fingerprint.clone())
        );

        // Clean up temp dir
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn parse_linux_metrics_two_snapshots_and_format_summary() {
        let snap1 = "\
cpu  1000 100 400 8000 500 0 0 0 0 0
---MEM---
MemTotal:       16777216 kB
MemFree:         2097152 kB
MemAvailable:   12373196 kB
Buffers:          524288 kB
Cached:          4194304 kB
---DISK---
/dev/sda1       104857600 65011712 39845888      62% /
---NET---
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999   1000    0    0    0     0          0         0  9999999   1000    0    0    0     0       0          0
  eth0: 1000000    500    0    0    0     0          0         0   500000    300    0    0    0     0       0          0
  eth1:  200000    100    0    0    0     0          0         0   100000     50    0    0    0     0       0          0
---LOAD---
0.42 0.35 0.28 2/345 12345
";

        // First sample: no prev_cpu/prev_net -> cpu_percent and net_*_bps are None.
        let (m1, cpu1, net1) = parse_linux_metrics(snap1, None, None, 0.0);
        assert_eq!(m1.cpu_percent, None);
        assert_eq!(m1.mem_total_mb, Some(16384));
        assert_eq!(m1.mem_used_mb, Some((16777216 - 12373196) / 1024)); // 4300 MB (~4.2G)
        assert_eq!(m1.disk_used_percent, Some(62));
        assert_eq!(m1.net_rx_bps, None);
        assert_eq!(m1.net_tx_bps, None);
        assert_eq!(m1.load_avg.as_deref(), Some("0.42 0.35 0.28"));
        assert!(m1.sampled_at > 0);
        assert_eq!(
            cpu1,
            Some(CpuSample {
                idle: 8500,
                total: 10000,
            })
        );
        // lo is ignored: eth0 + eth1
        assert_eq!(
            net1,
            Some(NetSample {
                rx_bytes: 1_200_000,
                tx_bytes: 600_000,
            })
        );

        // Second sample 3.0 seconds later:
        // CPU delta: total +1000 (11000 - 10000), idle +820 (9320 - 8500) => busy = 180 => 18.0%
        // Net delta: rx +368640 (120 KiB/s * 3s), tx +138240 (45 KiB/s * 3s); lo changes wildly and must be ignored.
        let snap2 = "\
cpu  1120 100 460 8800 520 0 0 0 0 0
---MEM---
MemTotal:       16777216 kB
MemFree:         2097152 kB
MemAvailable:   12373196 kB
Buffers:          524288 kB
Cached:          4194304 kB
---DISK---
/dev/sda1       104857600 65011712 39845888      62% /
---NET---
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999   9000    0    0    0     0          0         0 99999999   9000    0    0    0     0       0          0
  eth0: 1300000    700    0    0    0     0          0         0   600000    400    0    0    0     0       0          0
  eth1:  268640    150    0    0    0     0          0         0   138240     80    0    0    0     0       0          0
---LOAD---
0.50 0.40 0.30 1/345 12400
";

        let (m2, cpu2, net2) =
            parse_linux_metrics(snap2, cpu1, net1.map(|n| (n, 3.0)), 3.0);
        let cpu_pct = m2.cpu_percent.expect("delta cpu_percent");
        assert!((cpu_pct - 18.0).abs() < 0.01, "expected ~18%, got {cpu_pct}");
        assert_eq!(m2.mem_total_mb, Some(16384));
        assert_eq!(m2.mem_used_mb, Some(4300));
        assert_eq!(m2.disk_used_percent, Some(62));
        assert_eq!(m2.net_rx_bps, Some(122_880)); // 120 KiB/s
        assert_eq!(m2.net_tx_bps, Some(46_080)); // 45 KiB/s
        assert_eq!(m2.load_avg.as_deref(), Some("0.50 0.40 0.30"));
        assert!(cpu2.is_some());
        assert!(net2.is_some());

        assert_eq!(
            m2.format_summary(),
            "CPU 18% • RAM 4.2/16.0G • Disk 62% • ↓120K/s ↑45K/s"
        );
    }

    #[test]
    fn parse_linux_metrics_meminfo_fallback_without_mem_available() {
        let raw = "\
cpu  10 0 10 80 0 0 0 0 0 0
---MEM---
MemTotal:        524288 kB
MemFree:         131072 kB
Buffers:          65536 kB
Cached:           65536 kB
---DISK---
/dev/vda1 10000 5000 5000 50% /
---NET---
---LOAD---
1.00 0.50 0.25 1/100 42
";
        let (m, _, _) = parse_linux_metrics(raw, None, None, 0.0);
        assert_eq!(m.mem_total_mb, Some(512));
        assert_eq!(m.mem_used_mb, Some(256));
        assert_eq!(m.disk_used_percent, Some(50));
        assert_eq!(m.format_summary(), "RAM 256/512M • Disk 50%");
    }

    #[tokio::test]
    async fn ssh_connection_pool_basic_state_operations() {
        let pool = SshConnectionPool::new();
        let pool_clone = pool.clone();
        let host_a = uuid::Uuid::now_v7();
        let host_b = uuid::Uuid::now_v7();

        assert_eq!(pool.active_count(), 0);
        assert!(!pool.is_connected(host_a));
        assert!(pool.get_if_alive(host_a).is_none());

        // Invalidating or disconnecting unknown hosts is a clean no-op.
        pool.invalidate(host_a);
        pool.disconnect(host_a).await;
        pool_clone.disconnect_all().await;

        assert_eq!(pool.active_count(), 0);
        assert!(!pool_clone.is_connected(host_b));

        // get_or_connect with invalid config surfaces InvalidConfig and leaves pool empty.
        let bad_cfg = SshConnectConfig::new("", 22, "root", SshAuth::Agent);
        let err = pool.get_or_connect(host_a, bad_cfg).await;
        assert!(err.is_err());
        assert_eq!(pool.active_count(), 0);
        assert!(!pool.is_connected(host_a));
    }
}
