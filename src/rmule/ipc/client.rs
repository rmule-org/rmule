//! Dual-mode IPC/RPC client for `rmule` GUI frontend and CLI controllers.
//! Supports both:
//! - **Local mode**: OS-native Unix socket / Windows local endpoint (auto-spawns sibling `rmuled`).
//! - **Remote mode** (aMuleGUI-style): Authenticated NDJSON RPC over TCP (`host:port` + password).

use crate::rmule::ipc::protocol::{RpcEnvelope, RpcRequest, RpcResponse};
use crate::rmule::ipc::transport::{self, default_endpoint_path};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcTarget {
    Local(PathBuf),
    Remote {
        host: String,
        port: u16,
        password: String,
    },
}

#[derive(Debug, Clone)]
pub struct IpcClient {
    target: IpcTarget,
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new(default_endpoint_path())
    }
}

impl IpcClient {
    pub fn new(endpoint_path: PathBuf) -> Self {
        Self {
            target: IpcTarget::Local(endpoint_path),
        }
    }

    pub fn remote(host: impl Into<String>, port: u16, password: impl Into<String>) -> Self {
        Self {
            target: IpcTarget::Remote {
                host: host.into(),
                port,
                password: password.into(),
            },
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self.target, IpcTarget::Remote { .. })
    }

    pub fn target_label(&self) -> String {
        match &self.target {
            IpcTarget::Local(_) => "Local".to_string(),
            IpcTarget::Remote { host, port, .. } => format!("{host}:{port}"),
        }
    }

    pub fn endpoint_path(&self) -> Option<&Path> {
        match &self.target {
            IpcTarget::Local(p) => Some(p.as_path()),
            IpcTarget::Remote { .. } => None,
        }
    }

    /// Sends a single RPC request to local or remote `rmuled` and waits for its NDJSON response.
    pub fn call(&self, request: RpcRequest) -> io::Result<RpcResponse> {
        match &self.target {
            IpcTarget::Local(endpoint_path) => {
                let (mut stream, token) = transport::connect(endpoint_path)?;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                exchange_ndjson(&mut stream, RpcEnvelope { token, request })
            }
            IpcTarget::Remote {
                host,
                port,
                password,
            } => {
                let addr = (host.as_str(), *port)
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("Could not resolve remote host {host}:{port}"),
                        )
                    })?;
                let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                exchange_ndjson(
                    &mut stream,
                    RpcEnvelope {
                        token: Some(password.clone()),
                        request,
                    },
                )
            }
        }
    }

    /// Checks whether `rmuled` is reachable; in local mode, spawns sibling `rmuled` detached if needed.
    /// In remote mode, verifies connectivity via `RpcRequest::Ping` without spawning anything locally.
    pub fn ensure_daemon_running(&self) -> io::Result<u32> {
        match self.call(RpcRequest::Ping) {
            Ok(RpcResponse::Pong { pid, .. }) => return Ok(pid),
            Ok(RpcResponse::Error { message }) => {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
            }
            Err(e) if self.is_remote() => return Err(e),
            _ => {}
        }

        let IpcTarget::Local(ref endpoint_path) = self.target else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Remote rmuled unreachable",
            ));
        };

        let rmuled_bin = find_sibling_rmuled().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Could not locate sibling rmuled binary next to rmule",
            )
        })?;

        let mut cmd = Command::new(&rmuled_bin);
        cmd.arg("--endpoint")
            .arg(endpoint_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Start a new session so closing the launching terminal (SIGHUP) does not kill rmuled
            // SAFETY: `setsid()` is async-signal-safe and called in the forked child before exec.
            unsafe {
                cmd.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
        }

        cmd.spawn()?;

        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            if let Ok(RpcResponse::Pong { pid, .. }) = self.call(RpcRequest::Ping) {
                return Ok(pid);
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Timed out waiting for rmuled to accept IPC connections",
        ))
    }
}

fn exchange_ndjson<S: io::Read + Write>(
    stream: &mut S,
    env: RpcEnvelope,
) -> io::Result<RpcResponse> {
    let mut payload = serde_json::to_string(&env)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "rmuled closed connection without response",
        ));
    }

    serde_json::from_str::<RpcResponse>(line.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn find_sibling_rmuled() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "rmuled.exe"
    } else {
        "rmuled"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}
