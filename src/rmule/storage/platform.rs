//! Cross-platform storage primitives for macOS, Linux, and Windows.
//!
//! Encapsulates positional file I/O, durable syncing (`F_FULLFSYNC` on macOS,
//! `fdatasync` on Linux, `FlushFileBuffers` on Windows), atomic rename replacement,
//! cross-device error detection, and OS-native directories.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

/// Returns the user's home directory across macOS, Linux, and Windows.
pub fn home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE")
            && !profile.is_empty()
        {
            return PathBuf::from(profile);
        }
        if let (Ok(drive), Ok(path)) = (std::env::var("HOMEDRIVE"), std::env::var("HOMEPATH")) {
            return PathBuf::from(format!("{drive}{path}"));
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    PathBuf::from(".")
}

/// Returns rMule's OS-standard configuration/profile directory.
pub fn default_rmule_config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home_dir().join("Library/Application Support/rMule")
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.is_empty()
        {
            return PathBuf::from(appdata).join("rMule");
        }
        home_dir().join("AppData/Roaming/rMule")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("rmule");
        }
        home_dir().join(".config").join("rmule")
    }
}

/// Returns rMule's OS-standard default downloads root (`~/Downloads/rMule`).
pub fn default_downloads_root() -> PathBuf {
    home_dir().join("Downloads").join("rMule")
}

/// Returns candidate legacy aMule/eMule profile directories for the current OS.
pub fn candidate_emule_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = home_dir();

    #[cfg(target_os = "macos")]
    {
        dirs.push(home.join("Library/Application Support/aMule"));
        dirs.push(home.join(".aMule"));
    }

    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.is_empty()
        {
            dirs.push(PathBuf::from(&appdata).join("aMule"));
            dirs.push(PathBuf::from(&appdata).join("eMule"));
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.is_empty()
        {
            dirs.push(PathBuf::from(&local).join("aMule"));
            dirs.push(PathBuf::from(&local).join("eMule"));
        }
        dirs.push(home.join(".aMule"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        dirs.push(home.join(".aMule"));
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            dirs.push(PathBuf::from(xdg).join("aMule"));
        }
        dirs.push(home.join(".config/aMule"));
    }

    dirs
}

/// Durably flushes a file to non-volatile storage on the current OS:
/// - macOS: `File::sync_all()` calls `fcntl(F_FULLFSYNC)` in Rust std.
/// - Linux/Unix: `File::sync_data()` calls `fdatasync`.
/// - Windows: `File::sync_all()` calls `FlushFileBuffers`.
pub fn sync_file_durable(file: &File) -> io::Result<()> {
    #[cfg(any(target_os = "macos", windows))]
    {
        file.sync_all()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        file.sync_data()
    }
}

/// Syncs the parent directory metadata after an atomic rename on Unix platforms.
/// No-op on Windows (NTFS journals directory renames natively).
pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let dir = File::open(parent)?;
            if let Err(e) = dir.sync_all()
                && e.raw_os_error() != Some(libc::EINVAL)
            {
                return Err(e);
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = path;
        Ok(())
    }
}

/// Atomically replaces `dest` with `tmp` across macOS, Linux, and Windows.
pub fn atomic_replace(tmp: &Path, dest: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::rename(tmp, dest)?;
        sync_parent_dir(dest)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        // Rust's fs::rename on Windows uses MoveFileExW(MOVEFILE_REPLACE_EXISTING).
        // Retry briefly if an AV scanner or indexer momentarily holds a handle.
        let mut last_err = None;
        for attempt in 0..4 {
            match fs::rename(tmp, dest) {
                Ok(()) => return Ok(()),
                Err(e) if attempt < 3 && e.kind() == io::ErrorKind::PermissionDenied => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(15 * (attempt + 1)));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("atomic_replace failed on Windows")))
    }
}

/// Atomically writes `bytes` to `dest` via a sibling `.tmp` file with owner-only permissions
/// (`0600` on Unix) before writing, durably syncing, and atomically renaming into place.
pub fn write_private_file_atomic(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    sync_file_durable(&file)?;
    drop(file);
    atomic_replace(&tmp, dest)
}

/// Exclusive OS-level process lock held for the lifetime of the guard.
/// Prevents two `rmuled` instances from concurrently clobbering the same IPC endpoint and `.rmdl`/`.rmpart` files.
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    pub fn try_acquire(lock_path: &Path) -> io::Result<Self> {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(lock_path)?;
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor for the duration of this call.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("Another rmuled instance holds {}", lock_path.display()),
                    ));
                }
                return Err(err);
            }
            Ok(Self { _file: file })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            const ERROR_SHARING_VIOLATION: i32 = 32;
            match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(lock_path)
            {
                Ok(file) => Ok(Self { _file: file }),
                Err(err)
                    if err.kind() == io::ErrorKind::PermissionDenied
                        || err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) =>
                {
                    Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("Another rmuled instance holds {}", lock_path.display()),
                    ))
                }
                Err(e) => Err(e),
            }
        }
    }
}

static SIGNAL_SHUTDOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Returns true if `SIGTERM` or `SIGINT` has been received by this process.
pub fn signal_shutdown_requested() -> bool {
    SIGNAL_SHUTDOWN.load(std::sync::atomic::Ordering::Acquire)
}

/// Installs async-signal-safe `SIGTERM` / `SIGINT` handlers so `rmuled` flushes `.rmdl`,
/// state, and config cleanly on Ctrl-C, `kill`, or launchd/systemd stop.
pub fn install_shutdown_signal_handler() {
    #[cfg(unix)]
    {
        extern "C" fn on_term_signal(_sig: libc::c_int) {
            SIGNAL_SHUTDOWN.store(true, std::sync::atomic::Ordering::Release);
        }
        // SAFETY: `on_term_signal` only performs an atomic store (async-signal-safe).
        unsafe {
            libc::signal(libc::SIGTERM, on_term_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, on_term_signal as *const () as libc::sighandler_t);
        }
    }
}

/// Fills `buf` with cryptographically secure random bytes from the OS CSPRNG
/// (`/dev/urandom` on Unix, `SystemFunction036` / `RtlGenRandom` on Windows).
pub fn fill_os_random(buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = File::open("/dev/urandom")?;
        f.read_exact(buf)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn SystemFunction036(random_buffer: *mut u8, random_buffer_length: u32) -> u8;
        }
        // SAFETY: `buf` is a valid writable slice of length `buf.len()`.
        let ok = unsafe { SystemFunction036(buf.as_mut_ptr(), buf.len() as u32) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::other("Windows RtlGenRandom failed"))
        }
    }
}

/// Returns true if an `io::Error` indicates a cross-volume / cross-device rename error
/// (`EXDEV` on Unix, `ERROR_NOT_SAME_DEVICE` on Windows).
pub fn is_cross_device_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(18)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(17)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Writes `buf` completely at `offset` without mutating the file's seek cursor.
pub fn write_all_at(file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut written = 0usize;
        while written < buf.len() {
            let n = file.seek_write(&buf[written..], offset + written as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer at offset",
                ));
            }
            written += n;
        }
        Ok(())
    }
}

/// Reads exactly `buf.len()` bytes starting at `offset` (zero-fills past EOF if sparse tail).
pub fn read_exact_or_zero_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = read_at_once(file, offset + read_total as u64, &mut buf[read_total..])?;
        if n == 0 {
            buf[read_total..].fill(0);
            break;
        }
        read_total += n;
    }
    Ok(read_total)
}

fn read_at_once(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
}

/// Returns `true` if `err` indicates the destination volume is full (`ENOSPC` / `ERROR_DISK_FULL`).
pub fn is_out_of_space_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(28) // ENOSPC
    }
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(112) | Some(39))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Returns the available free disk space (in bytes) for the volume containing `path`
/// (walking up to the nearest existing ancestor directory if `path` does not exist yet).
pub fn available_disk_space_bytes(path: &Path) -> io::Result<u64> {
    let mut probe = path;
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent == probe {
            break;
        }
        probe = parent;
    }
    let target = if probe.exists() { probe } else { Path::new(".") };

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(target.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let block_size = if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        };
        Ok((stat.f_bavail as u64).saturating_mul(block_size))
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetDiskFreeSpaceExW(
                lpDirectoryName: *const u16,
                lpFreeBytesAvailableToCaller: *mut u64,
                lpTotalNumberOfBytes: *mut u64,
                lpTotalNumberOfFreeBytes: *mut u64,
            ) -> i32;
        }
        let wide: Vec<u16> = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(avail)
    }

    #[cfg(not(any(unix, windows)))]
    {
        Ok(u64::MAX)
    }
}

/// Verifies that the volume backing `path` has at least `min_free_mb` MiB of free space.
/// Returns `Ok(free_bytes)` when safe, or `Err(reason)` when the disk-full guard trips.
pub fn check_disk_space_guard(path: &Path, min_free_mb: u64) -> Result<u64, String> {
    let free = available_disk_space_bytes(path).unwrap_or(u64::MAX);
    if min_free_mb == 0 {
        return Ok(free);
    }
    let threshold = min_free_mb.saturating_mul(1024 * 1024);
    if free < threshold {
        let free_mb = free / (1024 * 1024);
        Err(format!(
            "Disk space protection active on {}: only {} MiB free (minimum required: {} MiB). Downloads paused to protect transfer metadata.",
            path.display(),
            free_mb,
            min_free_mb
        ))
    } else {
        Ok(free)
    }
}

#[cfg(test)]
mod platform_security_tests {
    use super::*;

    #[test]
    fn test_fill_os_random_produces_distinct_non_zero_tokens() {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        fill_os_random(&mut a).expect("csprng a");
        fill_os_random(&mut b).expect("csprng b");
        assert_ne!(a, [0u8; 16]);
        assert_ne!(b, [0u8; 16]);
        assert_ne!(a, b);
    }
}
