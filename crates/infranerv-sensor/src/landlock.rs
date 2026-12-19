//! Linux Landlock LSM ruleset builder (ABI v1-v4+).
//!
//! Ruleset creation and rule insertion run in the **parent** before `fork()`, returning an
//! `O_CLOEXEC` ruleset file descriptor. Only `apply_ruleset_fd_in_child` runs between `fork()`
//! and `execve()`, using exclusively async-signal-safe syscalls.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::SensorError;

const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;
const LANDLOCK_RULE_NET_PORT: libc::c_uint = 2;

// ABI v1 filesystem access rights
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
// ABI v2
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
// ABI v3
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

// ABI v4 network access rights
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const FS_ABI_V1_ALL: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

/// Minimal read-only runtime paths so dynamically linked interpreters (`sh`, `python3`, `node`)
/// can start under a strict allowlist without exposing `/home`, `/root`, `/tmp`, or `/proc`.
pub const DEFAULT_RUNTIME_READ_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/alternatives",
    "/etc/ssl/certs",
    "/dev/urandom",
    "/dev/zero",
];

/// Minimal runtime character devices needing read/write (without execute).
pub const DEFAULT_RUNTIME_RW_PATHS: &[&str] = &["/dev/null"];

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

// Linux UAPI declares `landlock_path_beneath_attr` as `__attribute__((packed))` (12 bytes).
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[derive(Debug, Clone, Default)]
pub struct LandlockConfig {
    pub enforce_fs: bool,
    pub include_runtime_paths: bool,
    pub include_exe_path: bool,
    pub allow_exec_target: Option<PathBuf>,
    pub allow_read: Vec<String>,
    pub allow_write: Vec<String>,
    pub block_tcp_connect: bool,
    pub allow_tcp_ports: Vec<u16>,
    pub block_tcp_bind: bool,
    pub allow_bind_ports: Vec<u16>,
}

impl LandlockConfig {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.enforce_fs
            || !self.allow_read.is_empty()
            || !self.allow_write.is_empty()
            || self.block_tcp_connect
            || self.block_tcp_bind
    }
}

/// Probes the running kernel's Landlock ABI version (returns `None` if unsupported).
#[must_use]
pub fn detect_abi() -> Option<u32> {
    // SAFETY: Passing null attr, 0 size, and VERSION flag queries the kernel ABI without mutating state.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 1 {
        u32::try_from(rc).ok()
    } else {
        None
    }
}

fn handled_fs_mask_for_abi(abi: u32) -> u64 {
    let mut mask = FS_ABI_V1_ALL;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    // Intentionally omit ABI v5 IOCTL_DEV so tty/pipe ioctl calls stay functional.
    mask
}

fn file_only_mask(handled_fs: u64) -> u64 {
    handled_fs
        & (LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_TRUNCATE)
}

/// Builds a Landlock ruleset fd in the parent process without restricting the parent itself.
/// Returns `Ok(None)` when `cfg` requests no enforcement.
pub fn build_ruleset(cfg: &LandlockConfig) -> Result<Option<OwnedFd>, SensorError> {
    if !cfg.is_active() {
        return Ok(None);
    }

    let abi = detect_abi().ok_or_else(|| {
        SensorError::Callback("Landlock LSM is not supported on this kernel".to_string())
    })?;

    let enforce_fs = cfg.enforce_fs || !cfg.allow_read.is_empty() || !cfg.allow_write.is_empty();
    let enforce_net = cfg.block_tcp_connect || cfg.block_tcp_bind;

    if enforce_net && abi < 4 {
        return Err(SensorError::Callback(format!(
            "Landlock TCP rules require ABI >= 4 (host kernel reports ABI v{abi})"
        )));
    }

    let handled_fs = if enforce_fs {
        handled_fs_mask_for_abi(abi)
    } else {
        0
    };
    let mut handled_net = 0u64;
    if cfg.block_tcp_connect {
        handled_net |= LANDLOCK_ACCESS_NET_CONNECT_TCP;
    }
    if cfg.block_tcp_bind {
        handled_net |= LANDLOCK_ACCESS_NET_BIND_TCP;
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
    };
    let attr_size = if enforce_net {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };

    // SAFETY: `attr` is initialized and valid for `attr_size` bytes.
    let raw_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            (&raw const attr).cast::<libc::c_void>(),
            attr_size,
            0 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return Err(SensorError::Callback(format!(
            "landlock_create_ruleset failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: kernel just returned a new open ruleset fd.
    let ruleset = unsafe { OwnedFd::from_raw_fd(raw_fd as libc::c_int) };

    if enforce_fs {
        if cfg.include_runtime_paths {
            for p in DEFAULT_RUNTIME_READ_PATHS {
                let path = Path::new(p);
                if path.exists() {
                    add_path_rule(&ruleset, path, handled_fs, false)?;
                }
            }
            for p in DEFAULT_RUNTIME_RW_PATHS {
                let path = Path::new(p);
                if path.exists() {
                    let rw_no_exec = handled_fs
                        & (LANDLOCK_ACCESS_FS_READ_FILE
                            | LANDLOCK_ACCESS_FS_WRITE_FILE
                            | LANDLOCK_ACCESS_FS_TRUNCATE);
                    add_exact_access_rule(&ruleset, path, rw_no_exec)?;
                }
            }
        }
        if let Some(exe) = &cfg.allow_exec_target {
            add_path_rule(&ruleset, exe, handled_fs, false)?;
        }
        for p in &cfg.allow_read {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                continue;
            }
            add_path_rule(&ruleset, Path::new(trimmed), handled_fs, false)?;
        }
        for p in &cfg.allow_write {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                continue;
            }
            add_path_rule(&ruleset, Path::new(trimmed), handled_fs, true)?;
        }
    }

    if cfg.block_tcp_connect {
        for port in &cfg.allow_tcp_ports {
            add_net_port_rule(&ruleset, *port, LANDLOCK_ACCESS_NET_CONNECT_TCP)?;
        }
    }
    if cfg.block_tcp_bind {
        for port in &cfg.allow_bind_ports {
            add_net_port_rule(&ruleset, *port, LANDLOCK_ACCESS_NET_BIND_TCP)?;
        }
    }

    Ok(Some(ruleset))
}

fn open_path_beneath_fd(path: &Path) -> Result<OwnedFd, SensorError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        SensorError::Callback(format!(
            "Landlock path contains NUL byte: '{}'",
            path.display()
        ))
    })?;

    // SAFETY: `c_path` is NUL-terminated; O_PATH | O_CLOEXEC avoids read side effects or leaks.
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(SensorError::Callback(format!(
            "failed to open Landlock path '{}': {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw_fd` is a newly opened descriptor owned by the returned `OwnedFd`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn add_exact_access_rule(
    ruleset: &OwnedFd,
    path: &Path,
    allowed_access: u64,
) -> Result<(), SensorError> {
    let target_fd = open_path_beneath_fd(path)?;
    let rule = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: target_fd.as_raw_fd(),
    };
    // SAFETY: `rule` is packed and valid for `size_of::<LandlockPathBeneathAttr>()` bytes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            (&raw const rule).cast::<libc::c_void>(),
            0 as libc::c_uint,
        )
    };
    if rc != 0 {
        return Err(SensorError::Callback(format!(
            "landlock_add_rule failed for '{}': {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn add_path_rule(
    ruleset: &OwnedFd,
    path: &Path,
    handled_fs: u64,
    allow_write: bool,
) -> Result<(), SensorError> {
    let target_fd = open_path_beneath_fd(path)?;

    // SAFETY: `stat` is POD and safely zero-initialized before fstat fills it.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `target_fd` is valid and `stat` is writable.
    if unsafe { libc::fstat(target_fd.as_raw_fd(), &raw mut stat) } != 0 {
        return Err(SensorError::Callback(format!(
            "fstat failed for Landlock path '{}': {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }

    let is_dir = (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let allowed = if allow_write {
        if is_dir {
            handled_fs
        } else {
            file_only_mask(handled_fs)
        }
    } else if is_dir {
        handled_fs
            & (LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR)
    } else {
        handled_fs & (LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE)
    };

    let rule = LandlockPathBeneathAttr {
        allowed_access: allowed,
        parent_fd: target_fd.as_raw_fd(),
    };
    // SAFETY: `rule` is packed and valid for `size_of::<LandlockPathBeneathAttr>()` bytes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            (&raw const rule).cast::<libc::c_void>(),
            0 as libc::c_uint,
        )
    };
    if rc != 0 {
        return Err(SensorError::Callback(format!(
            "landlock_add_rule failed for '{}': {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn add_net_port_rule(ruleset: &OwnedFd, port: u16, access: u64) -> Result<(), SensorError> {
    let rule = LandlockNetPortAttr {
        allowed_access: access,
        port: u64::from(port),
    };
    // SAFETY: `rule` is initialized and valid for `size_of::<LandlockNetPortAttr>()` bytes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_NET_PORT,
            (&raw const rule).cast::<libc::c_void>(),
            0 as libc::c_uint,
        )
    };
    if rc != 0 {
        return Err(SensorError::Callback(format!(
            "landlock_add_rule failed for TCP port {port}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Applies `ruleset_fd` to the calling process and closes it.
///
/// # Safety
/// Async-signal-safe: executes only `prctl`, `syscall`, and `close`. Intended for use in a
/// freshly forked child immediately before `execve`.
pub unsafe fn apply_ruleset_fd_in_child(ruleset_fd: libc::c_int) -> Result<(), libc::c_int> {
    // SAFETY: prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) is async-signal-safe and required by Landlock.
    if unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        // SAFETY: `__errno_location` returns the calling thread's errno slot.
        let errno = unsafe { *libc::__errno_location() };
        // SAFETY: closing the child's copy of ruleset_fd prevents leaks on error.
        let _ = unsafe { libc::close(ruleset_fd) };
        return Err(errno);
    }

    // SAFETY: `ruleset_fd` is a valid Landlock ruleset fd created by the parent.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset_fd,
            0 as libc::c_uint,
        )
    };
    // SAFETY: `__errno_location` returns the calling thread's errno slot.
    let errno = if rc != 0 {
        unsafe { *libc::__errno_location() }
    } else {
        0
    };
    // SAFETY: close ruleset fd regardless of outcome.
    let _ = unsafe { libc::close(ruleset_fd) };

    if rc != 0 { Err(errno) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_struct_sizes_match_linux_kernel_abi() {
        assert_eq!(std::mem::size_of::<LandlockRulesetAttr>(), 16);
        assert_eq!(std::mem::size_of::<LandlockPathBeneathAttr>(), 12);
        assert_eq!(std::mem::size_of::<LandlockNetPortAttr>(), 16);
    }

    #[test]
    fn handled_fs_mask_scales_by_abi_and_omits_ioctl_dev() {
        assert_eq!(handled_fs_mask_for_abi(1), FS_ABI_V1_ALL);
        assert_eq!(
            handled_fs_mask_for_abi(2),
            FS_ABI_V1_ALL | LANDLOCK_ACCESS_FS_REFER
        );
        assert_eq!(
            handled_fs_mask_for_abi(8),
            FS_ABI_V1_ALL | LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE
        );
    }

    #[test]
    fn inactive_config_returns_none() {
        assert!(build_ruleset(&LandlockConfig::default()).unwrap().is_none());
    }

    #[test]
    fn unprivileged_child_blocks_canary_and_tcp_with_eacces() {
        let Some(abi) = detect_abi() else {
            return;
        };
        let base = std::env::temp_dir().join(format!(
            "infranerv-ll-test-{}-{}",
            std::process::id(),
            ulid::Ulid::generate()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let allowed = base.join("allowed.txt");
        let canary = base.join("canary.txt");
        std::fs::write(&allowed, b"ok").unwrap();
        std::fs::write(&canary, b"TOP_SECRET").unwrap();

        let cfg = LandlockConfig {
            enforce_fs: true,
            include_runtime_paths: false,
            include_exe_path: false,
            allow_exec_target: None,
            allow_read: vec![allowed.to_string_lossy().into_owned()],
            allow_write: Vec::new(),
            block_tcp_connect: abi >= 4,
            allow_tcp_ports: Vec::new(),
            block_tcp_bind: false,
            allow_bind_ports: Vec::new(),
        };
        let ruleset = build_ruleset(&cfg).unwrap().expect("ruleset fd");
        let c_allowed = CString::new(allowed.as_os_str().as_bytes()).unwrap();
        let c_canary = CString::new(canary.as_os_str().as_bytes()).unwrap();
        let check_tcp = abi >= 4;
        let ruleset_fd = ruleset.as_raw_fd();

        // SAFETY: child executes strictly async-signal-safe libc syscalls and exits via `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe {
                if apply_ruleset_fd_in_child(ruleset_fd).is_err() {
                    libc::_exit(10);
                }
                let ok_fd = libc::open(c_allowed.as_ptr(), libc::O_RDONLY);
                if ok_fd < 0 {
                    libc::_exit(11);
                }
                let _ = libc::close(ok_fd);

                let bad_fd = libc::open(c_canary.as_ptr(), libc::O_RDONLY);
                if bad_fd >= 0 {
                    let _ = libc::close(bad_fd);
                    libc::_exit(12);
                }
                if *libc::__errno_location() != libc::EACCES {
                    libc::_exit(13);
                }

                if check_tcp {
                    let sock = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                    if sock < 0 {
                        libc::_exit(14);
                    }
                    let addr = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: 9u16.to_be(),
                        sin_addr: libc::in_addr {
                            s_addr: libc::INADDR_LOOPBACK.to_be(),
                        },
                        sin_zero: [0; 8],
                    };
                    let rc = libc::connect(
                        sock,
                        (&raw const addr).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    );
                    let err = *libc::__errno_location();
                    let _ = libc::close(sock);
                    if rc == 0 || err != libc::EACCES {
                        libc::_exit(15);
                    }
                }
                libc::_exit(0);
            }
        }
        drop(ruleset);

        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(rc, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "Landlock child failed with raw status={status} exit={}",
            libc::WEXITSTATUS(status)
        );
    }
}
