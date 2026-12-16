use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use infranerv_protocol::redact::RedactedEvent;
use thiserror::Error;
use ulid::Ulid;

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

    fn kill_remaining(&self) -> io::Result<()> {
        let procs_path = self.path.join("cgroup.procs");
        let procs = fs::read_to_string(&procs_path).unwrap_or_default();
        if !procs.trim().is_empty() {
            fs::write(self.path.join("cgroup.kill"), b"1")?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn cleanup(&mut self) -> Option<String> {
        if self.cleaned {
            return None;
        }
        self.cleaned = true;
        match fs::remove_dir(&self.path) {
            Ok(()) => None,
            Err(err) => Some(format!(
                "could not remove cgroup '{}': {err}",
                self.path.display()
            )),
        }
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

struct TraceState {
    child: Child,
    exit_code: Option<i32>,
    exit_deadline: Option<Instant>,
}

/// Spawns `cfg.command` inside a fresh leaf cgroup v2 using an O_CLOEXEC readiness pipe so the
/// kernel filters on `cgroup_id` before `execve` fires.
pub fn run_trace<F>(cfg: &TraceConfig, mut on_event: F) -> Result<TraceSummary, TraceError>
where
    F: FnMut(&RedactedEvent) -> bool,
{
    if cfg.command.is_empty() {
        return Err(TraceError::EmptyCommand);
    }

    let session_id = Ulid::generate();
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

    let command = &cfg.command;
    let stdout_to_stderr = cfg.child_stdout_to_stderr;

    let events_captured = run_probe_session(
        &probe_cfg,
        || {
            let (rd_fd, wr_fd) = create_pipe_cloexec()
                .map_err(|e| SensorError::Callback(format!("pipe2 failed: {e}")))?;
            let child_rd = rd_fd.as_raw_fd();
            let child_wr = wr_fd.as_raw_fd();

            let mut cmd = Command::new(&command[0]);
            cmd.args(&command[1..]);
            cmd.stdin(Stdio::inherit());
            cmd.stderr(Stdio::inherit());
            if stdout_to_stderr {
                cmd.stdout(Stdio::from(io::stderr()));
            } else {
                cmd.stdout(Stdio::inherit());
            }

            // SAFETY: Inside `pre_exec` we invoke only async-signal-safe libc calls (`close`, `read`)
            // and non-allocating `io::Error` constructors.
            unsafe {
                cmd.pre_exec(move || {
                    libc::close(child_wr);
                    let mut byte = 0u8;
                    loop {
                        let n = libc::read(child_rd, (&raw mut byte).cast::<libc::c_void>(), 1);
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::EINTR) {
                                continue;
                            }
                            let _ = libc::close(child_rd);
                            return Err(err);
                        }
                        if n == 0 || byte != GO_BYTE {
                            let _ = libc::close(child_rd);
                            return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                        }
                        break;
                    }
                    libc::close(child_rd);
                    Ok(())
                });
            }

            let mut child = cmd.spawn().map_err(|e| {
                SensorError::Callback(format!("failed to spawn '{}': {e}", command[0]))
            })?;
            drop(rd_fd);

            let pid = child.id();
            root_pid = pid;
            let procs_path = cg_path.join("cgroup.procs");
            if let Err(err) = fs::write(&procs_path, pid.to_string()) {
                // Closing wr_fd sends EOF to pre_exec, aborting the child before execve runs.
                drop(wr_fd);
                let _ = child.wait();
                return Err(SensorError::Callback(format!(
                    "failed to move pid {pid} into '{}': {err}",
                    procs_path.display()
                )));
            }

            let mut wr_file = File::from(wr_fd);
            if let Err(err) = wr_file.write_all(&[GO_BYTE]) {
                drop(wr_file);
                let _ = child.wait();
                return Err(SensorError::Callback(format!(
                    "failed to signal child readiness pipe: {err}"
                )));
            }
            drop(wr_file);

            *state.borrow_mut() = Some(TraceState {
                child,
                exit_code: None,
                exit_deadline: None,
            });
            Ok(())
        },
        |ev| {
            *by_kind.entry(ev.as_event().kind.clone()).or_insert(0) += 1;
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
            if let Ok(Some(status)) = ts.child.try_wait() {
                ts.exit_code = Some(exit_status_to_code(status));
                ts.exit_deadline = Some(Instant::now() + settle);
            }
            false
        },
    )?;

    let mut exit_code = 0;
    if let Some(mut ts) = state.into_inner() {
        if let Some(code) = ts.exit_code {
            exit_code = code;
        } else if let Ok(status) = ts.child.wait() {
            exit_code = exit_status_to_code(status);
        }
    }

    let mut cleanup_warning = None;
    if cfg.kill_on_exit
        && let Err(err) = cg_guard.kill_remaining()
    {
        cleanup_warning = Some(format!("cgroup.kill failed: {err}"));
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
        cleanup_warning,
    })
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

fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .or_else(|| status.signal().map(|sig| 128 + sig))
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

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
}
