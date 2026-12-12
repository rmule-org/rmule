//! Cross-platform local IPC transport:
//! - macOS & Linux: Unix Domain Socket (`rmuled.sock` with `0600` owner-only permissions).
//! - Windows: `127.0.0.1` loopback TCP with random per-session auth token in `rmuled.endpoint`.

use crate::rmule::storage::platform;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default per-user IPC endpoint path.
pub fn default_endpoint_path() -> PathBuf {
    let dir = platform::default_rmule_config_dir();
    #[cfg(unix)]
    {
        dir.join("rmuled.sock")
    }
    #[cfg(windows)]
    {
        dir.join("rmuled.endpoint")
    }
}

pub enum LocalStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    Tcp(std::net::TcpStream),
}

impl LocalStream {
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            LocalStream::Unix(s) => s.set_read_timeout(dur),
            #[cfg(windows)]
            LocalStream::Tcp(s) => s.set_read_timeout(dur),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            LocalStream::Unix(s) => s.set_write_timeout(dur),
            #[cfg(windows)]
            LocalStream::Tcp(s) => s.set_write_timeout(dur),
        }
    }
}

impl Read for LocalStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            LocalStream::Unix(s) => s.read(buf),
            #[cfg(windows)]
            LocalStream::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for LocalStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            LocalStream::Unix(s) => s.write(buf),
            #[cfg(windows)]
            LocalStream::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            LocalStream::Unix(s) => s.flush(),
            #[cfg(windows)]
            LocalStream::Tcp(s) => s.flush(),
        }
    }
}

pub struct LocalListener {
    endpoint_path: PathBuf,
    auth_token: Option<String>,
    _instance_lock: crate::rmule::storage::platform::InstanceLock,
    #[cfg(unix)]
    inner: std::os::unix::net::UnixListener,
    #[cfg(windows)]
    inner: std::net::TcpListener,
}

impl LocalListener {
    pub fn bind(endpoint_path: &Path) -> io::Result<Self> {
        if let Some(parent) = endpoint_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        // Acquire an OS-level exclusive lock BEFORE touching the socket/endpoint file
        // so concurrent GUI/CLI auto-spawns cannot unlink a live daemon's socket.
        let lock_path = PathBuf::from(format!("{}.lock", endpoint_path.display()));
        let instance_lock = crate::rmule::storage::platform::InstanceLock::try_acquire(&lock_path)?;

        // Check if an existing daemon is already alive at this endpoint
        if connect(endpoint_path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("rmuled is already running at {}", endpoint_path.display()),
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if endpoint_path.exists() {
                let _ = fs::remove_file(endpoint_path);
            }
            let inner = std::os::unix::net::UnixListener::bind(endpoint_path)?;
            let _ = fs::set_permissions(endpoint_path, fs::Permissions::from_mode(0o600));
            inner.set_nonblocking(true)?;
            Ok(Self {
                endpoint_path: endpoint_path.to_path_buf(),
                auth_token: None,
                _instance_lock: instance_lock,
                inner,
            })
        }

        #[cfg(windows)]
        {
            let inner = std::net::TcpListener::bind("127.0.0.1:0")?;
            let port = inner.local_addr()?.port();
            let token = generate_session_token();
            fs::write(endpoint_path, format!("{port}:{token}\n"))?;
            inner.set_nonblocking(true)?;
            Ok(Self {
                endpoint_path: endpoint_path.to_path_buf(),
                auth_token: Some(token),
                _instance_lock: instance_lock,
                inner,
            })
        }
    }

    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    pub fn endpoint_path(&self) -> &Path {
        &self.endpoint_path
    }

    pub fn accept_nonblocking(&self) -> io::Result<Option<LocalStream>> {
        #[cfg(unix)]
        {
            match self.inner.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    Ok(Some(LocalStream::Unix(stream)))
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        }
        #[cfg(windows)]
        {
            match self.inner.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    Ok(Some(LocalStream::Tcp(stream)))
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        }
    }
}

impl Drop for LocalListener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.endpoint_path);
    }
}

/// Connects to a running `rmuled` endpoint, returning `(stream, optional_auth_token)`.
pub fn connect(endpoint_path: &Path) -> io::Result<(LocalStream, Option<String>)> {
    #[cfg(unix)]
    {
        let stream = std::os::unix::net::UnixStream::connect(endpoint_path)?;
        Ok((LocalStream::Unix(stream), None))
    }
    #[cfg(windows)]
    {
        let raw = fs::read_to_string(endpoint_path)?;
        let line = raw.trim();
        let (port_s, token) = line.split_once(':').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Invalid rmuled.endpoint format")
        })?;
        let port: u16 = port_s.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Invalid port in rmuled.endpoint")
        })?;
        let stream = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_secs(2),
        )?;
        Ok((LocalStream::Tcp(stream), Some(token.to_string())))
    }
}

#[cfg(windows)]
fn generate_session_token() -> String {
    let mut bytes = [0u8; 16];
    if crate::rmule::storage::platform::fill_os_random(&mut bytes).is_err() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        bytes = crate::rmule::ed2k::md4_digest(format!("{now}:{}:rmuled", std::process::id()).as_bytes());
    }
    crate::rmule::model::encode_hex_upper(&bytes)
}
