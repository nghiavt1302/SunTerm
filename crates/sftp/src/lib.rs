//! Dual-pane SFTP filesystem abstraction and transfer queue.

pub mod local_edit;
pub mod provider;
pub mod sudo_provider;
pub mod transfer;

pub use local_edit::{open_file_in_editor, LocalEditEntry, LocalEditManager, LocalEditStatus};
pub use provider::{FileSystemProvider, FsEntry, LocalFsProvider, SftpError, SftpFsProvider, SftpResult};
pub use sudo_provider::{parse_ls_output, sh_quote, SudoSftpProvider};
pub use tc_core::{CoreError, CoreResult};
pub use transfer::{TransferDirection, TransferItem, TransferQueue, TransferStatus};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("tc_sftp_test_{}_{}_{}", name, std::process::id(), n))
    }

    #[tokio::test]
    async fn local_fs_provider_crud_operations() {
        let root = temp_dir("crud");
        let fs = LocalFsProvider::with_root("TestLocal", &root);
        let root_str = root.to_string_lossy().into_owned();

        // mkdir & canonicalize
        fs.mkdir(&root_str).await.expect("mkdir root");
        let sub_dir = root.join("subdir");
        let sub_dir_str = sub_dir.to_string_lossy().into_owned();
        fs.mkdir(&sub_dir_str).await.expect("mkdir subdir");

        let canonical = fs.canonicalize(&sub_dir_str).await.expect("canonicalize");
        assert!(canonical.ends_with("subdir"));

        // write_file & read_file
        let file_a = root.join("hello.txt");
        let file_a_str = file_a.to_string_lossy().into_owned();
        fs.write_file(&file_a_str, b"hello sftp").await.expect("write");
        let content = fs.read_file(&file_a_str).await.expect("read");
        assert_eq!(content, b"hello sftp");

        // chmod & stat
        fs.chmod(&file_a_str, 0o640).await.expect("chmod");
        let meta = fs.stat(&file_a_str).await.expect("stat");
        assert_eq!(meta.name, "hello.txt");
        assert!(!meta.is_dir);
        assert_eq!(meta.size, 10);
        #[cfg(unix)]
        assert_eq!(meta.permissions, Some(0o640));

        // list_dir (directories first, then files)
        let entries = fs.list_dir(&root_str).await.expect("list_dir");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "subdir");
        assert!(entries[0].is_dir);
        assert_eq!(entries[1].name, "hello.txt");
        assert!(!entries[1].is_dir);

        // rename
        let file_b = root.join("renamed.txt");
        let file_b_str = file_b.to_string_lossy().into_owned();
        fs.rename(&file_a_str, &file_b_str).await.expect("rename");
        assert_eq!(fs.read_file(&file_b_str).await.unwrap(), b"hello sftp");

        // remove file & dir
        fs.remove(&file_b_str, false).await.expect("remove file");
        fs.remove(&sub_dir_str, true).await.expect("remove dir");
        assert!(fs.list_dir(&root_str).await.unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn transfer_queue_local_to_local_with_progress() {
        let root = temp_dir("transfer");
        let src_provider: Arc<dyn FileSystemProvider> =
            Arc::new(LocalFsProvider::with_root("PaneA", &root));
        let dst_provider: Arc<dyn FileSystemProvider> =
            Arc::new(LocalFsProvider::with_root("PaneB", &root));

        let root_str = root.to_string_lossy().into_owned();
        src_provider.mkdir(&root_str).await.unwrap();

        // Create a 200 KiB payload (spans multiple 64 KiB transfer chunks)
        let payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
        let src_path = root.join("source.bin").to_string_lossy().into_owned();
        let dst_path = root.join("dest.bin").to_string_lossy().into_owned();
        src_provider.write_file(&src_path, &payload).await.unwrap();

        let queue = TransferQueue::new();
        let id = queue.enqueue(
            TransferDirection::LocalToLocal,
            src_provider.clone(),
            &src_path,
            dst_provider.clone(),
            &dst_path,
        );

        let finished = queue.wait_for(id).await.expect("transfer record");
        assert_eq!(finished.status, TransferStatus::Completed);
        assert_eq!(finished.source_name, "source.bin");
        assert_eq!(finished.total_bytes, payload.len() as u64);
        assert_eq!(finished.bytes_transferred, payload.len() as u64);
        assert!((finished.progress() - 1.0).abs() < f32::EPSILON);

        let copied = dst_provider.read_file(&dst_path).await.unwrap();
        assert_eq!(copied, payload);

        assert_eq!(queue.list().len(), 1);
        queue.clear_finished();
        assert!(queue.list().is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn transfer_queue_pause_resume_and_rate_limit() {
        let root = temp_dir("pause_rate");
        let src_provider: Arc<dyn FileSystemProvider> =
            Arc::new(LocalFsProvider::with_root("PaneA", &root));
        let dst_provider: Arc<dyn FileSystemProvider> =
            Arc::new(LocalFsProvider::with_root("PaneB", &root));

        let root_str = root.to_string_lossy().into_owned();
        src_provider.mkdir(&root_str).await.unwrap();

        // 256 KiB payload = 4 chunks of 64 KiB
        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let src_path = root.join("throttled.bin").to_string_lossy().into_owned();
        let dst_path = root.join("throttled_out.bin").to_string_lossy().into_owned();
        src_provider.write_file(&src_path, &payload).await.unwrap();

        let queue = TransferQueue::new();
        assert_eq!(queue.rate_limit(), None);
        // Limit to 512 KiB/s -> 4 chunks of 64 KiB should take >= ~0.5s
        queue.set_rate_limit(Some(512 * 1024));
        assert_eq!(queue.rate_limit(), Some(512 * 1024));

        let start = std::time::Instant::now();
        let id = queue.enqueue(
            TransferDirection::LocalToLocal,
            src_provider.clone(),
            &src_path,
            dst_provider.clone(),
            &dst_path,
        );

        // Immediately pause and verify it stays paused and does not finish
        queue.pause(id);
        assert!(!TransferStatus::Paused.is_finished());

        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let mid = queue.get(id).expect("transfer item");
        assert_eq!(mid.status, TransferStatus::Paused);
        assert_eq!(mid.bytes_per_sec, 0);

        // Resume and wait for completion
        let resume_start = std::time::Instant::now();
        queue.resume(id);
        let finished = queue.wait_for(id).await.expect("completed item");
        let resume_elapsed = resume_start.elapsed();

        assert_eq!(finished.status, TransferStatus::Completed);
        assert_eq!(finished.bytes_transferred, payload.len() as u64);
        assert_eq!(finished.bytes_per_sec, 0);
        // 256 KiB at 512 KiB/s should take at least ~350ms (accounting for scheduling jitter)
        assert!(
            resume_elapsed >= std::time::Duration::from_millis(350),
            "expected rate-limited transfer to take >= 350ms, took {:?}",
            resume_elapsed
        );
        assert!(start.elapsed() >= std::time::Duration::from_millis(500));

        let copied = dst_provider.read_file(&dst_path).await.unwrap();
        assert_eq!(copied, payload);

        // Clearing rate limit returns None
        queue.set_rate_limit(None);
        assert_eq!(queue.rate_limit(), None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sh_quote_escapes_special_characters() {
        assert_eq!(sh_quote("simple"), "'simple'");
        assert_eq!(sh_quote("hello world"), "'hello world'");
        assert_eq!(sh_quote("it's a test"), "'it'\\''s a test'");
        assert_eq!(sh_quote("$(rm -rf /)"), "'$(rm -rf /)'");
        assert_eq!(sh_quote("a; echo pwned; b"), "'a; echo pwned; b'");
        assert_eq!(sh_quote(""), "''");
    }

    #[test]
    fn parse_ls_output_parses_gnu_and_permissions() {
        let gnu_output = "\
total 24
drwxr-xr-x 2 root root 4096 1700000000 .
drwxr-xr-x 5 root root 4096 1700000000 ..
drwxr-xr-x 2 root root 4096 1700000100 etc
-rw-r--r-- 1 root root 1234 1700000200 my config file.conf
lrwxrwxrwx 1 root root   11 1700000300 current -> /opt/v2
-rwsr-xr-x 1 root root 8192 1700000400 sudo_bin
";
        let entries = parse_ls_output("/var", gnu_output);
        assert_eq!(entries.len(), 4);

        // Directories first
        assert_eq!(entries[0].name, "etc");
        assert_eq!(entries[0].path, "/var/etc");
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].size, 4096);
        assert_eq!(entries[0].permissions, Some(0o755));
        assert_eq!(entries[0].modified, Some(1_700_000_100));

        // Files sorted alphabetically (case-insensitive)
        assert_eq!(entries[1].name, "current");
        assert_eq!(entries[1].path, "/var/current");
        assert!(!entries[1].is_dir);
        assert_eq!(entries[1].permissions, Some(0o777));
        assert_eq!(entries[1].modified, Some(1_700_000_300));

        assert_eq!(entries[2].name, "my config file.conf");
        assert_eq!(entries[2].path, "/var/my config file.conf");
        assert!(!entries[2].is_dir);
        assert_eq!(entries[2].size, 1234);
        assert_eq!(entries[2].permissions, Some(0o644));
        assert_eq!(entries[2].modified, Some(1_700_000_200));

        assert_eq!(entries[3].name, "sudo_bin");
        assert_eq!(entries[3].permissions, Some(0o4755));

        // Standard BSD/macOS fallback format (without --time-style=+%s)
        let bsd_output = "\
total 8
drwxr-x---  3 root  wheel   96 Jan 15 10:30 logs
-rw-------@ 1 root  wheel  512 Dec  1  2024 secret key.pem
";
        let bsd_entries = parse_ls_output("/", bsd_output);
        assert_eq!(bsd_entries.len(), 2);
        assert_eq!(bsd_entries[0].name, "logs");
        assert_eq!(bsd_entries[0].path, "/logs");
        assert!(bsd_entries[0].is_dir);
        assert_eq!(bsd_entries[0].permissions, Some(0o750));
        assert_eq!(bsd_entries[0].modified, None);

        assert_eq!(bsd_entries[1].name, "secret key.pem");
        assert_eq!(bsd_entries[1].path, "/secret key.pem");
        assert!(!bsd_entries[1].is_dir);
        assert_eq!(bsd_entries[1].size, 512);
        assert_eq!(bsd_entries[1].permissions, Some(0o600));
    }
}
