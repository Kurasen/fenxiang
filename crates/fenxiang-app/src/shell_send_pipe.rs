//! Port of `Fenxiang.App/ShellSendPipe.cs`.
//!
//! Loopback IPC used by the Explorer context menu. The elevated tray binds a
//! TCP listener on `127.0.0.1:0`, writes a random per-run token plus the
//! chosen port to `%LOCALAPPDATA%\Fenxiang\ipc.json`, and accepts file paths
//! from the un-elevated `--shell-send` client. Multi-file selections arriving
//! within a 400 ms window are debounced and merged into one batch.

use fenxiang_core::config::AppConfigStore;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const DESCRIPTOR_FILE_NAME: &str = "ipc.json";
pub const DEBOUNCE_WINDOW_MS: u64 = 400;
pub const DEBOUNCE_WINDOW: Duration = Duration::from_millis(DEBOUNCE_WINDOW_MS);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct IpcDescriptor {
    pub port: i32,
    pub token: String,
    pub pid: i32,
}

impl Default for IpcDescriptor {
    fn default() -> Self {
        Self {
            port: 0,
            token: String::new(),
            pid: 0,
        }
    }
}

pub struct ShellSendPipe;

impl ShellSendPipe {
    pub fn descriptor_path() -> PathBuf {
        PathBuf::from(AppConfigStore::default_app_data_dir()).join(DESCRIPTOR_FILE_NAME)
    }

    /// Best-effort delivery to the running tray using the default descriptor.
    pub fn try_deliver(paths: &[String], timeout_ms: u64) -> bool {
        Self::try_deliver_at(&Self::descriptor_path(), paths, timeout_ms)
    }

    /// Best-effort delivery using an explicit descriptor path.
    pub fn try_deliver_at(descriptor_path: &Path, paths: &[String], timeout_ms: u64) -> bool {
        if paths.is_empty() {
            return false;
        }
        let Some(descriptor) = Self::read_descriptor_at(descriptor_path) else {
            return false;
        };

        let connect_timeout = Duration::from_millis(timeout_ms.max(1));
        let addr = SocketAddr::from(([127, 0, 0, 1], descriptor.port as u16));
        let Ok(stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
            return false;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));

        let result = (|| -> std::io::Result<bool> {
            let mut writer = stream.try_clone()?;
            writer.write_all(descriptor.token.as_bytes())?;
            writer.write_all(b"\n")?;
            for path in paths {
                if !path.trim().is_empty() {
                    writer.write_all(path.as_bytes())?;
                    writer.write_all(b"\n")?;
                }
            }
            writer.flush()?;
            let _ = stream.shutdown(Shutdown::Write);

            let mut reader = BufReader::new(stream);
            let mut acknowledgement = String::new();
            let n = reader.read_line(&mut acknowledgement)?;
            if n == 0 {
                return Ok(false);
            }
            let acknowledgement = acknowledgement.trim_end_matches(['\r', '\n']);
            Ok(acknowledgement == "OK")
        })();

        result.unwrap_or(false)
    }

    pub fn read_descriptor() -> Option<IpcDescriptor> {
        Self::read_descriptor_at(&Self::descriptor_path())
    }

    pub fn read_descriptor_at(descriptor_path: &Path) -> Option<IpcDescriptor> {
        let bytes = fs::read(descriptor_path).ok()?;
        let json = String::from_utf8_lossy(&bytes);
        let descriptor: IpcDescriptor = serde_json::from_str(&json).ok()?;
        if descriptor.port < 1 || descriptor.port > 65535 {
            return None;
        }
        if descriptor.token.trim().is_empty() {
            return None;
        }
        Some(descriptor)
    }

    pub fn delete_descriptor_if_owned(token: &str) {
        Self::delete_descriptor_if_owned_at(&Self::descriptor_path(), token);
    }

    pub fn delete_descriptor_if_owned_at(descriptor_path: &Path, token: &str) {
        if let Some(descriptor) = Self::read_descriptor_at(descriptor_path) {
            if descriptor.token == token {
                let _ = fs::remove_file(descriptor_path);
            }
        }
    }
}

type BatchHandler = Arc<dyn Fn(Vec<String>) + Send + Sync>;

/// Tray-side loopback listener. Owns `ipc.json` and removes it on dispose.
pub struct ShellSendIpcServer {
    listener: TcpListener,
    descriptor_path: PathBuf,
    token: String,
    port: u16,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    sender: Option<mpsc::Sender<Vec<String>>>,
    worker_thread: Option<JoinHandle<()>>,
    disposed: bool,
}

impl ShellSendIpcServer {
    /// Starts a server with the default descriptor path and the 400 ms
    /// debounce window.
    pub fn new<F>(on_batch: F) -> std::io::Result<Self>
    where
        F: Fn(Vec<String>) + Send + Sync + 'static,
    {
        Self::with_options(ShellSendPipe::descriptor_path(), DEBOUNCE_WINDOW, on_batch)
    }

    /// Starts a server with an explicit descriptor path and debounce window.
    pub fn with_options<P, F>(descriptor_path: P, debounce: Duration, on_batch: F) -> std::io::Result<Self>
    where
        P: AsRef<Path>,
        F: Fn(Vec<String>) + Send + Sync + 'static,
    {
        let descriptor_path = descriptor_path.as_ref().to_path_buf();
        if let Some(parent) = descriptor_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let token = random_hex_token(16);
        let descriptor = IpcDescriptor {
            port: port as i32,
            token: token.clone(),
            pid: std::process::id() as i32,
        };
        let json = serde_json::to_string(&descriptor)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        fs::write(&descriptor_path, json.as_bytes())?;

        let (sender, receiver) = mpsc::channel::<Vec<String>>();
        let handler: BatchHandler = Arc::new(on_batch);
        let worker_thread = thread::Builder::new()
            .name("fenxiang-shell-send-debounce".to_string())
            .spawn(move || debounce_worker(receiver, debounce, handler))?;

        let stop = Arc::new(AtomicBool::new(false));
        let accept_listener = listener.try_clone()?;
        let accept_stop = Arc::clone(&stop);
        let accept_token = token.clone();
        let accept_sender = sender.clone();
        let accept_thread = thread::Builder::new()
            .name("fenxiang-shell-send-accept".to_string())
            .spawn(move || {
                accept_loop(
                    accept_listener,
                    accept_token,
                    accept_stop,
                    accept_sender,
                );
            })?;

        Ok(Self {
            listener,
            descriptor_path,
            token,
            port,
            stop,
            accept_thread: Some(accept_thread),
            sender: Some(sender),
            worker_thread: Some(worker_thread),
            disposed: false,
        })
    }

    /// Starts a server that invokes a per-path callback for each path in the
    /// debounced batch (compatible with the C# `Action<string> onPath` shape).
    pub fn with_path_handler<P, F>(
        descriptor_path: P,
        debounce: Duration,
        on_path: F,
    ) -> std::io::Result<Self>
    where
        P: AsRef<Path>,
        F: Fn(String) + Send + Sync + 'static,
    {
        Self::with_options(descriptor_path, debounce, move |batch| {
            for path in batch {
                on_path(path);
            }
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn descriptor_path(&self) -> &Path {
        &self.descriptor_path
    }

    pub fn dispose(&mut self) {
        self.stop_internal();
    }

    fn stop_internal(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        self.stop.store(true, Ordering::SeqCst);
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        self.sender.take();
        if let Some(handle) = self.worker_thread.take() {
            let _ = handle.join();
        }
        let _ = &self.listener;
        ShellSendPipe::delete_descriptor_if_owned_at(&self.descriptor_path, &self.token);
    }
}

impl Drop for ShellSendIpcServer {
    fn drop(&mut self) {
        self.stop_internal();
    }
}

fn debounce_worker(
    receiver: mpsc::Receiver<Vec<String>>,
    debounce: Duration,
    handler: BatchHandler,
) {
    let mut pending: Vec<String> = Vec::new();
    loop {
        match receiver.recv() {
            Ok(paths) => pending.extend(paths),
            Err(_) => {
                flush_batch(&mut pending, &handler);
                return;
            }
        }

        let mut disconnected = false;
        loop {
            if pending.is_empty() {
                break;
            }
            match receiver.recv_timeout(debounce) {
                Ok(more) => pending.extend(more),
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        flush_batch(&mut pending, &handler);
        if disconnected {
            return;
        }
    }
}

fn flush_batch(pending: &mut Vec<String>, handler: &BatchHandler) {
    if pending.is_empty() {
        return;
    }
    let batch = std::mem::take(pending);
    handler(batch);
}

fn accept_loop(
    listener: TcpListener,
    token: String,
    stop: Arc<AtomicBool>,
    sender: mpsc::Sender<Vec<String>>,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let token = token.clone();
                let sender = sender.clone();
                let _ = thread::Builder::new()
                    .name("fenxiang-shell-send-client".to_string())
                    .spawn(move || handle_client(stream, &token, &sender));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return,
        }
    }
}

fn handle_client(mut stream: TcpStream, expected_token: &str, sender: &mpsc::Sender<Vec<String>>) {
    let _ = stream.set_nodelay(true);
    let result = (|| -> std::io::Result<()> {
        let reader_stream = stream.try_clone()?;
        let mut reader = BufReader::new(reader_stream);

        let mut token_line = String::new();
        if reader.read_line(&mut token_line)? == 0 {
            return Ok(());
        }
        let token = token_line.trim_end_matches(['\r', '\n']);
        if token != expected_token {
            return Ok(());
        }

        let mut paths: Vec<String> = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let cleaned = line.trim_end_matches(['\r', '\n']);
            if !cleaned.is_empty() {
                paths.push(cleaned.to_string());
            }
        }

        if !paths.is_empty() {
            let _ = sender.send(paths);
        }
        stream.write_all(b"OK\n")?;
        stream.flush()?;
        Ok(())
    })();
    let _ = result;
}

fn random_hex_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_descriptor_path(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("fenxiang-shell-send-{}-{}-{}", tag, std::process::id(), unique))
            .join(DESCRIPTOR_FILE_NAME)
    }

    #[test]
    fn loopback_round_trip_delivers_paths_and_writes_ok() {
        let descriptor_path = temp_descriptor_path("roundtrip");
        let (tx, rx) = mpsc::channel::<Vec<String>>();
        let mut server = ShellSendIpcServer::with_options(
            &descriptor_path,
            DEBOUNCE_WINDOW,
            move |batch| {
                let _ = tx.send(batch);
            },
        )
        .expect("server should bind loopback");

        let descriptor = ShellSendPipe::read_descriptor_at(&descriptor_path)
            .expect("descriptor should exist");
        assert_eq!(descriptor.port as u16, server.port());
        assert_eq!(descriptor.token, server.token());
        assert_eq!(descriptor.token.len(), 32);

        let paths = vec![
            "first.txt".to_string(),
            "second file.txt".to_string(),
        ];
        assert!(ShellSendPipe::try_deliver_at(&descriptor_path, &paths, 1000));

        let batch = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("batch should arrive after debounce");
        assert_eq!(batch, paths);

        server.dispose();
        assert!(!descriptor_path.exists(), "owned descriptor must be removed on dispose");
    }

    #[test]
    fn wrong_token_is_not_acknowledged_and_not_delivered() {
        let descriptor_path = temp_descriptor_path("badtoken");
        let (tx, rx) = mpsc::channel::<Vec<String>>();
        let mut server = ShellSendIpcServer::with_options(
            &descriptor_path,
            Duration::from_millis(80),
            move |batch| {
                let _ = tx.send(batch);
            },
        )
        .expect("server should bind loopback");

        let mut descriptor = ShellSendPipe::read_descriptor_at(&descriptor_path).unwrap();
        descriptor.token = "wrong".to_string();
        fs::write(
            &descriptor_path,
            serde_json::to_string(&descriptor).unwrap().as_bytes(),
        )
        .unwrap();

        assert!(!ShellSendPipe::try_deliver_at(
            &descriptor_path,
            &["ignored.txt".to_string()],
            1000
        ));
        assert!(rx.recv_timeout(Duration::from_millis(250)).is_err());
        server.dispose();
    }

    #[test]
    fn multiple_sends_within_400ms_are_merged_into_one_batch() {
        let descriptor_path = temp_descriptor_path("debounce");
        let batches: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&batches);
        let (notify_tx, notify_rx) = mpsc::channel::<()>();
        let notify_sink = Arc::new(Mutex::new(notify_tx));

        let mut server = ShellSendIpcServer::with_options(
            &descriptor_path,
            DEBOUNCE_WINDOW,
            move |batch| {
                sink.lock().unwrap().push(batch);
                if let Ok(tx) = notify_sink.lock() {
                    let _ = tx.send(());
                }
            },
        )
        .expect("server should bind loopback");

        let first = vec!["alpha.txt".to_string()];
        let second = vec!["beta.txt".to_string(), "gamma.txt".to_string()];
        assert!(ShellSendPipe::try_deliver_at(&descriptor_path, &first, 1000));
        thread::sleep(Duration::from_millis(120));
        assert!(ShellSendPipe::try_deliver_at(&descriptor_path, &second, 1000));

        notify_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("merged batch should flush after the 400 ms debounce");
        {
            let recorded = batches.lock().unwrap();
            assert_eq!(recorded.len(), 1, "sends within 400 ms must merge");
            assert_eq!(
                recorded[0],
                vec![
                    "alpha.txt".to_string(),
                    "beta.txt".to_string(),
                    "gamma.txt".to_string()
                ]
            );
        }

        // A later send after the first batch flushed starts a new batch.
        let third = vec!["delta.txt".to_string()];
        assert!(ShellSendPipe::try_deliver_at(&descriptor_path, &third, 1000));
        notify_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second batch should arrive");
        {
            let recorded = batches.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert_eq!(recorded[1], third);
        }

        server.dispose();
    }
}
