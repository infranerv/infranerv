use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use infranerv_protocol::EventEnvelope;
use infranerv_protocol::policy::CompiledPolicy;
use infranerv_protocol::redact::RedactedEvent;
use serde_json::Value;
use thiserror::Error;
use ulid::Ulid;

use crate::landlock::{LandlockConfig, apply_ruleset_fd_in_child, build_ruleset};
use crate::{ProbeConfig, SensorError, run_probe_session};

const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
const GO_BYTE: u8 = b'G';

#[derive(Debug, Error)]
pub enum TraceError {
    #[error("trace command must not be empty")]
    EmptyCommand,
    #[error("failed to create cgroup '{path}': {source}")]
    CreateCgroup {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to stat cgroup '{path}': {source}")]
    StatCgroup {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("sensor error: {0}")]
    Sensor(#[from] SensorError),
}

pub struct TraceConfig {
    pub ebpf_object: PathBuf,
    pub command: Vec<String>,
    pub settle_ms: u64,
    pub kill_on_exit: bool,
    pub child_stdout_to_stderr: bool,
    pub session_id: Option<Ulid>,
    pub keep_root: bool,
    pub landlock: Option<LandlockConfig>,
    pub freeze_policy: Option<CompiledPolicy>,
}

#[derive(Debug, Clone)]
pub struct FreezeRecord {
    pub triggered_at_mono_ns: u64,
    pub triggered_by_event_id: Ulid,
    pub rule: &'static str,
    pub target: String,
    pub cgroup_id: u64,
    pub frozen_confirmed: bool,
    pub freeze_error: Option<String>,
}

#[derive(Debug)]
pub struct TraceSummary {
    pub session_id: Ulid,
    pub cgroup_path: PathBuf,
    pub cgroup_id: u64,
    pub root_pid: u32,
    pub exit_code: i32,
    pub events_captured: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub freeze_event: Option<FreezeRecord>,
    pub cleanup_warning: Option<String>,
}

struct CgroupGuard {
    path: PathBuf,
    cleaned: bool,
}

impl CgroupGuard {
    fn create(session_id: Ulid) -> Result<(Self, u64), TraceError> {
        let path = Path::new(CGROUP_V2_ROOT).join(cgroup_dir_name(session_id));
        fs::create_dir(&path).map_err(|source| TraceError::CreateCgroup {
            path: path.display().to_string(),
            source,
        })?;
        let guard = Self {
            path: path.clone(),
            cleaned: false,
        };
        let meta = fs::metadata(&path).map_err(|source| TraceError::StatCgroup {
            path: path.display().to_string(),
            source,
        })?;
        Ok((guard, meta.ino()))
    }

    fn freeze(&self) -> io::Result<bool> {
        fs::write(self.path.join("cgroup.freeze"), b"1")?;
        for _ in 0..20 {
            let events = fs::read_to_string(self.path.join("cgroup.events")).unwrap_or_default();
            if events.lines().any(|line| line.trim() == "frozen 1") {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(false)
    }

    fn kill_remaining(&self) -> io::Result<()> {
        let procs_path = self.path.join("cgroup.procs");
        let procs = fs::read_to_string(&procs_path).unwrap_or_default();
        if !procs.trim().is_empty() {
            // Linux 5.14+ kills frozen tasks directly via cgroup.kill without unfreezing first.
            if let Err(kill_err) = fs::write(self.path.join("cgroup.kill"), b"1") {
                let _ = fs::write(self.path.join("cgroup.freeze"), b"0");
                return Err(kill_err);
            }
            for _ in 0..20 {
                let rem = fs::read_to_string(&procs_path).unwrap_or_default();
                if rem.trim().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(())
    }

    fn cleanup(&mut self) -> Option<String> {
        if self.cleaned {
            return None;
        }
        self.cleaned = true;
        for attempt in 0..10 {
            match fs::remove_dir(&self.path) {
                Ok(()) => return None,
                Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt < 9 => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    return Some(format!(
                        "could not remove cgroup '{}': {err}",
                        self.path.display()
                    ));
                }
            }
        }
        None
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        if !self.cleaned {
            let procs = fs::read_to_string(self.path.join("cgroup.procs")).unwrap_or_default();
            if !procs.trim().is_empty() && fs::write(self.path.join("cgroup.kill"), b"1").is_err() {
                let _ = fs::write(self.path.join("cgroup.freeze"), b"0");
            }
            let _ = fs::remove_dir(&self.path);
        }
    }
}

struct ChildPipes {
    go_rd: libc::c_int,
    go_wr: libc::c_int,
    err_rd: libc::c_int,
    err_wr: libc::c_int,
}

struct TraceState {
    pid: libc::pid_t,
    exit_code: Option<i32>,
    exit_deadline: Option<Instant>,
}

fn match_freeze_trigger(
    policy: &CompiledPolicy,
    ev: &EventEnvelope,
) -> Option<(&'static str, String)> {
    match ev.kind.as_str() {
        "file.open" => {
            let path = ev.payload.get("path").and_then(Value::as_str)?;
            policy.match_canary_path(path)?;
            Some(("canary_path_access", path.to_string()))
        }
        "net.connect" => {
            let dst_addr = ev.payload.get("dst_addr").and_then(Value::as_str)?;
            policy.match_denied_ip(dst_addr)?;
            let target = match ev.payload.get("dst_port").and_then(Value::as_u64) {
                Some(port) => format!("{dst_addr}:{port}"),
                None => dst_addr.to_string(),
            };
            Some(("denied_egress_ip", target))
        }
        _ => None,
    }
}

/// Spawns `cfg.command` inside a fresh leaf cgroup v2 using direct `fork` + `O_CLOEXEC`
/// readiness and error pipes so `cgroup_id` is filtered, privileges dropped, and optional
/// Landlock rules applied before `execve` fires without deadlocking.
pub fn run_trace<F>(cfg: &TraceConfig, mut on_event: F) -> Result<TraceSummary, TraceError>
where
    F: FnMut(&RedactedEvent) -> bool,
{
    if cfg.command.is_empty() {
        return Err(TraceError::EmptyCommand);
    }

    let exe_path = resolve_executable(&cfg.command[0])
        .map_err(|e| SensorError::Callback(format!("cannot resolve '{}': {e}", cfg.command[0])))?;

    // Build Landlock ruleset fd in parent before creating cgroup or loading eBPF (fail-fast).
    let mut ruleset_fd = match &cfg.landlock {
        Some(ll_cfg) if ll_cfg.is_active() => {
            let mut effective = ll_cfg.clone();
            if effective.include_exe_path && effective.allow_exec_target.is_none() {
                effective.allow_exec_target = Some(exe_path.clone());
            }
            build_ruleset(&effective)?
        }
        _ => None,
    };

    let session_id = cfg.session_id.unwrap_or_else(Ulid::generate);
    let (mut cg_guard, cgroup_id) = CgroupGuard::create(session_id)?;
    let cg_path = cg_guard.path.clone();
    let settle = Duration::from_millis(cfg.settle_ms);

    let probe_cfg = ProbeConfig {
        ebpf_object: cfg.ebpf_object.clone(),
        all_cgroups: false,
        cgroup_ids: vec![cgroup_id],
        max_events: 0,
        ignore_self_pid: true,
        session_id: Some(session_id),
    };

    let state: RefCell<Option<TraceState>> = RefCell::new(None);
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut root_pid: u32 = 0;
    let mut freeze_event: Option<FreezeRecord> = None;

    let command = &cfg.command;
    let stdout_to_stderr = cfg.child_stdout_to_stderr;
    let drop_ids = resolve_sudo_ids(cfg.keep_root);

    let events_captured = run_probe_session(
        &probe_cfg,
        || {
            let raw_ruleset_fd = ruleset_fd.as_ref().map_or(-1, AsRawFd::as_raw_fd);
            let (child_pid, go_wr, err_rd) = spawn_gated_child(
                &exe_path,
                command,
                session_id,
                drop_ids,
                raw_ruleset_fd,
                stdout_to_stderr,
            )?;
            // Parent no longer needs the Landlock ruleset fd after fork().
            drop(ruleset_fd.take());
            root_pid = u32::try_from(child_pid).unwrap_or(0);

            let procs_path = cg_path.join("cgroup.procs");
            if let Err(err) = fs::write(&procs_path, child_pid.to_string()) {
                drop(go_wr);
                drop(err_rd);
                let _ = wait_child(child_pid, false);
                return Err(SensorError::Callback(format!(
                    "failed to move pid {child_pid} into '{}': {err}",
                    procs_path.display()
                )));
            }

            let mut wr_file = File::from(go_wr);
            if let Err(err) = wr_file.write_all(&[GO_BYTE]) {
                drop(wr_file);
                drop(err_rd);
                let _ = wait_child(child_pid, false);
                return Err(SensorError::Callback(format!(
                    "failed to signal child readiness pipe: {err}"
                )));
            }
            drop(wr_file);

            match read_exec_errno(err_rd) {
                Ok(None) => {}
                Ok(Some(errno)) => {
                    let _ = wait_child(child_pid, false);
                    return Err(SensorError::Callback(format!(
                        "child containment/execve '{}' failed: {}",
                        command[0],
                        io::Error::from_raw_os_error(errno)
                    )));
                }
                Err(err) => {
                    let _ = wait_child(child_pid, false);
                    return Err(SensorError::Callback(format!(
                        "failed reading child exec status pipe: {err}"
                    )));
                }
            }

            *state.borrow_mut() = Some(TraceState {
                pid: child_pid,
                exit_code: None,
                exit_deadline: None,
            });
            Ok(())
        },
        |ev| {
            let raw_ev = ev.as_event();
            *by_kind.entry(raw_ev.kind.clone()).or_insert(0) += 1;

            if let Some(policy) = &cfg.freeze_policy
                && freeze_event.is_none()
                && let Some((rule, target)) = match_freeze_trigger(policy, raw_ev)
            {
                let triggered_at_mono_ns = raw_ev.t_mono_ns.parse::<u64>().unwrap_or(0);
                let (frozen_confirmed, freeze_error) = match cg_guard.freeze() {
                    Ok(ok) => (ok, None),
                    Err(err) => (false, Some(err.to_string())),
                };
                freeze_event = Some(FreezeRecord {
                    triggered_at_mono_ns,
                    triggered_by_event_id: raw_ev.event_id,
                    rule,
                    target,
                    cgroup_id,
                    frozen_confirmed,
                    freeze_error,
                });
                if let Some(ts) = state.borrow_mut().as_mut()
                    && ts.exit_deadline.is_none()
                {
                    ts.exit_deadline = Some(Instant::now() + settle);
                }
            }

            on_event(ev)
        },
        || {
            let mut slot = state.borrow_mut();
            let Some(ts) = slot.as_mut() else {
                return true;
            };
            if let Some(deadline) = ts.exit_deadline {
                return Instant::now() >= deadline;
            }
            match wait_child(ts.pid, true) {
                Ok(Some(code)) => {
                    ts.exit_code = Some(code);
                    ts.exit_deadline = Some(Instant::now() + settle);
                }
                Err(_) => {
                    ts.exit_code = Some(1);
                    ts.exit_deadline = Some(Instant::now() + settle);
                }
                Ok(None) => {}
            }
            false
        },
    )?;

    // Kill BEFORE blocking waitpid so a frozen cgroup terminates immediately instead of hanging.
    let mut cleanup_warning = None;
    if (cfg.kill_on_exit || freeze_event.is_some())
        && let Err(err) = cg_guard.kill_remaining()
    {
        cleanup_warning = Some(format!("cgroup.kill failed: {err}"));
    }

    let mut exit_code = 0;
    if let Some(ts) = state.into_inner() {
        if let Some(code) = ts.exit_code {
            exit_code = code;
        } else if let Ok(Some(code)) = wait_child(ts.pid, false) {
            exit_code = code;
        }
    }

    if let Some(msg) = cg_guard.cleanup() {
        cleanup_warning = Some(match cleanup_warning {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
    }

    Ok(TraceSummary {
        session_id,
        cgroup_path: cg_path,
        cgroup_id,
        root_pid,
        exit_code,
        events_captured,
        by_kind,
        freeze_event,
        cleanup_warning,
    })
}

#[derive(Clone, Copy)]
struct DropIds {
    uid: libc::uid_t,
    gid: libc::gid_t,
}

fn resolve_sudo_ids(keep_root: bool) -> Option<DropIds> {
    if keep_root {
        return None;
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let uid: libc::uid_t = std::env::var("SUDO_UID").ok()?.trim().parse().ok()?;
    let gid: libc::gid_t = std::env::var("SUDO_GID").ok()?.trim().parse().ok()?;
    if uid == 0 {
        return None;
    }
    Some(DropIds { uid, gid })
}

fn spawn_gated_child(
    exe_path: &Path,
    command: &[String],
    session_id: Ulid,
    drop_ids: Option<DropIds>,
    ruleset_fd: libc::c_int,
    stdout_to_stderr: bool,
) -> Result<(libc::pid_t, OwnedFd, OwnedFd), SensorError> {
    let c_exe = CString::new(exe_path.as_os_str().as_bytes())
        .map_err(|_| SensorError::Callback("executable path contains NUL byte".into()))?;

    let mut c_args = Vec::with_capacity(command.len());
    for arg in command {
        c_args.push(
            CString::new(arg.as_bytes())
                .map_err(|_| SensorError::Callback("command argument contains NUL byte".into()))?,
        );
    }
    let mut arg_ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    arg_ptrs.push(std::ptr::null());

    // Build envp in the parent before fork() so the child stays async-signal-safe.
    let mut c_env: Vec<CString> = Vec::new();
    for (k, v) in std::env::vars_os() {
        if k.as_bytes() == b"INFRANERV_SESSION_ID" {
            continue;
        }
        let mut entry = Vec::with_capacity(k.as_bytes().len() + 1 + v.as_bytes().len());
        entry.extend_from_slice(k.as_bytes());
        entry.push(b'=');
        entry.extend_from_slice(v.as_bytes());
        if let Ok(cstr) = CString::new(entry) {
            c_env.push(cstr);
        }
    }
    c_env.push(
        CString::new(format!("INFRANERV_SESSION_ID={session_id}"))
            .map_err(|_| SensorError::Callback("session_id contains NUL byte".into()))?,
    );
    let mut env_ptrs: Vec<*const libc::c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let (go_rd, go_wr) = create_pipe_cloexec()
        .map_err(|e| SensorError::Callback(format!("pipe2 (go) failed: {e}")))?;
    let (err_rd, err_wr) = create_pipe_cloexec()
        .map_err(|e| SensorError::Callback(format!("pipe2 (err) failed: {e}")))?;

    let pipes = ChildPipes {
        go_rd: go_rd.as_raw_fd(),
        go_wr: go_wr.as_raw_fd(),
        err_rd: err_rd.as_raw_fd(),
        err_wr: err_wr.as_raw_fd(),
    };

    let _ = io::stdout().flush();
    let _ = io::stderr().flush();

    // SAFETY: No background threads exist yet in the tracer; child executes only async-signal-safe
    // libc syscalls and exits via `_exit` without dropping Rust allocations.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(SensorError::Callback(format!(
            "fork failed: {}",
            io::Error::last_os_error()
        )));
    }
    if pid == 0 {
        // SAFETY: Freshly forked child owns `pipes.go_rd`, `pipes.err_wr`, and `ruleset_fd`, and never returns.
        unsafe {
            child_entry(
                c_exe.as_ptr(),
                arg_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                pipes,
                drop_ids,
                ruleset_fd,
                stdout_to_stderr,
            )
        };
    }

    drop(go_rd);
    drop(err_wr);
    Ok((pid, go_wr, err_rd))
}

unsafe fn child_entry(
    exe: *const libc::c_char,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
    pipes: ChildPipes,
    drop_ids: Option<DropIds>,
    ruleset_fd: libc::c_int,
    stdout_to_stderr: bool,
) -> ! {
    unsafe {
        libc::close(pipes.go_wr);
        libc::close(pipes.err_rd);

        if stdout_to_stderr {
            let _ = libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO);
        }

        let mut byte = 0u8;
        loop {
            let n = libc::read(pipes.go_rd, (&raw mut byte).cast::<libc::c_void>(), 1);
            if n < 0 {
                if *libc::__errno_location() == libc::EINTR {
                    continue;
                }
                let _ = libc::close(pipes.go_rd);
                libc::_exit(126);
            }
            if n == 0 || byte != GO_BYTE {
                let _ = libc::close(pipes.go_rd);
                libc::_exit(126);
            }
            break;
        }
        libc::close(pipes.go_rd);

        if let Some(ids) = drop_ids {
            let gid = ids.gid;
            if libc::setgroups(1, &gid) != 0
                || libc::setresgid(gid, gid, gid) != 0
                || libc::setresuid(ids.uid, ids.uid, ids.uid) != 0
            {
                let errno = *libc::__errno_location();
                let buf = errno.to_ne_bytes();
                let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
                let _ = libc::close(pipes.err_wr);
                if ruleset_fd >= 0 {
                    let _ = libc::close(ruleset_fd);
                }
                libc::_exit(126);
            }
        }

        if ruleset_fd >= 0
            && let Err(errno) = apply_ruleset_fd_in_child(ruleset_fd)
        {
            let buf = errno.to_ne_bytes();
            let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
            let _ = libc::close(pipes.err_wr);
            libc::_exit(126);
        }

        libc::execve(exe, argv, envp);

        let errno = *libc::__errno_location();
        let buf = errno.to_ne_bytes();
        let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
        let _ = libc::close(pipes.err_wr);
        libc::_exit(127);
    }
}

fn read_exec_errno(err_rd: OwnedFd) -> io::Result<Option<i32>> {
    let mut reader = File::from(err_rd);
    let mut buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if filled == 0 {
        Ok(None)
    } else if filled == 4 {
        Ok(Some(i32::from_ne_bytes(buf)))
    } else {
        Ok(Some(libc::EIO))
    }
}

fn wait_child(pid: libc::pid_t, nonblocking: bool) -> io::Result<Option<i32>> {
    let mut status: libc::c_int = 0;
    let flags = if nonblocking { libc::WNOHANG } else { 0 };
    loop {
        // SAFETY: `status` points to writable stack memory for `waitpid`.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        return Ok(Some(wait_status_to_code(status)));
    }
}

fn wait_status_to_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn resolve_executable(program: &str) -> io::Result<PathBuf> {
    if program.contains('/') {
        return Ok(PathBuf::from(program));
    }
    let path_var =
        std::env::var_os("PATH").ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable '{program}' not found in PATH"),
    ))
}

#[must_use]
pub fn cgroup_dir_name(session_id: Ulid) -> String {
    format!("infranerv-{session_id}")
}

fn create_pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` points to a valid 2-element array of `c_int`.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and returned two newly allocated unique FDs.
    let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((rd, wr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_dir_name_is_safe_single_component() {
        let id = Ulid::generate();
        let name = cgroup_dir_name(id);
        assert!(name.starts_with("infranerv-"));
        assert!(!name.contains('/'));
        assert!(!name.contains(".."));
    }

    #[test]
    fn pipe_cloexec_delivers_go_byte_and_eof() {
        let (rd, wr) = create_pipe_cloexec().expect("pipe2");
        let mut wr_file = File::from(wr);
        wr_file.write_all(&[GO_BYTE]).expect("write");
        drop(wr_file);

        let mut rd_file = File::from(rd);
        let mut buf = [0u8; 2];
        let n = rd_file.read(&mut buf).expect("read");
        assert_eq!(n, 1);
        assert_eq!(buf[0], GO_BYTE);
        assert_eq!(rd_file.read(&mut buf).expect("eof"), 0);
    }

    #[test]
    fn resolve_executable_finds_sh_and_preserves_explicit_path() {
        let sh = resolve_executable("sh").expect("sh in PATH");
        assert!(sh.is_file());
        let explicit = resolve_executable("/bin/echo").expect("explicit path");
        assert_eq!(explicit, PathBuf::from("/bin/echo"));
    }
}
