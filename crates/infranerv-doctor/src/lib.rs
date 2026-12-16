use std::ffi::CStr;
use std::fs;
use std::path::{Path, PathBuf};

use nix::sys::statfs::{CGROUP2_SUPER_MAGIC, statfs};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum CoverageTier {
    Full,
    Degraded { reasons: Vec<String> },
    InventoryOnly { reasons: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsInfo {
    pub sysname: String,
    pub release: String,
    pub machine: String,
    pub kernel_major: u32,
    pub kernel_minor: u32,
    pub kernel_patch: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtfProbe {
    pub path: String,
    pub exists: bool,
    pub readable: bool,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CgroupV2Probe {
    pub mount_path: String,
    pub mounted: bool,
    pub freeze_supported: bool,
    pub kill_supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfProbe {
    pub ringbuf_supported: bool,
    pub cap_bpf: bool,
    pub cap_perfmon: bool,
    pub cap_sys_admin: bool,
    pub cap_net_admin: bool,
    pub unprivileged_bpf_disabled: Option<i32>,
    pub lockdown_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LandlockProbe {
    pub supported: bool,
    pub abi_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInstallProbe {
    pub claude_code_detected: bool,
    pub mcp_project_config_detected: bool,
    pub cursor_detected: bool,
    pub codex_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub coverage_tier: CoverageTier,
    pub os: OsInfo,
    pub btf: BtfProbe,
    pub cgroup_v2: CgroupV2Probe,
    pub ebpf: EbpfProbe,
    pub landlock: LandlockProbe,
    pub local_agents: AgentInstallProbe,
    pub remediation_hints: Vec<String>,
}

#[must_use]
pub fn run_diagnostics() -> DoctorReport {
    let os = probe_os();
    let kernel_tuple = (os.kernel_major, os.kernel_minor, os.kernel_patch);

    let btf = probe_btf();
    let cgroup_v2 = probe_cgroup_v2(kernel_tuple);
    let ebpf = probe_ebpf(kernel_tuple);
    let landlock = probe_landlock();
    let local_agents = probe_local_agents();

    let mut hard_blockers = Vec::new();
    let mut degraded_reasons = Vec::new();
    let mut hints = Vec::new();

    if kernel_tuple < (5, 8, 0) {
        hard_blockers.push(format!(
            "kernel-{}.{}.{}-below-5.8-ringbuf-minimum",
            os.kernel_major, os.kernel_minor, os.kernel_patch
        ));
    }
    if !btf.readable {
        hard_blockers.push("vmlinux-btf-missing-or-unreadable".to_string());
        hints.push(
            "Ensure CONFIG_DEBUG_INFO_BTF=y and /sys/kernel/btf/vmlinux is readable.".to_string(),
        );
    }
    if !cgroup_v2.mounted {
        hard_blockers.push("cgroup-v2-not-mounted-at-/sys/fs/cgroup".to_string());
        hints.push(
            "Boot with systemd.unified_cgroup_hierarchy=1 so /sys/fs/cgroup uses cgroup2fs."
                .to_string(),
        );
    }
    if ebpf.lockdown_mode.as_deref() == Some("confidentiality") {
        hard_blockers.push("kernel-lockdown-confidentiality-blocks-bpf".to_string());
    }

    if !(ebpf.cap_bpf || ebpf.cap_sys_admin) {
        degraded_reasons.push("missing-cap-bpf-or-cap-sys-admin".to_string());
        hints.push(
            "Run with `sudo infranerv doctor` or grant `sudo setcap cap_bpf,cap_perfmon,cap_sys_admin+ep $(which infranerv)` for Full kernel-verified coverage."
                .to_string(),
        );
    }
    if !landlock.supported {
        degraded_reasons.push("landlock-lsm-unavailable".to_string());
    }

    let coverage_tier = if !hard_blockers.is_empty() {
        CoverageTier::InventoryOnly {
            reasons: hard_blockers,
        }
    } else if !degraded_reasons.is_empty() {
        CoverageTier::Degraded {
            reasons: degraded_reasons,
        }
    } else {
        CoverageTier::Full
    };

    DoctorReport {
        coverage_tier,
        os,
        btf,
        cgroup_v2,
        ebpf,
        landlock,
        local_agents,
        remediation_hints: hints,
    }
}

fn probe_os() -> OsInfo {
    // SAFETY: `utsname` is a plain C struct of fixed char arrays; zeroing it is valid.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `uts` points to writable stack memory of size `sizeof(libc::utsname)`.
    let rc = unsafe { libc::uname(&mut uts) };

    let (sysname, release, machine) = if rc == 0 {
        (
            cstr_array_to_string(&uts.sysname),
            cstr_array_to_string(&uts.release),
            cstr_array_to_string(&uts.machine),
        )
    } else {
        ("unknown".into(), "0.0.0".into(), "unknown".into())
    };

    let (kernel_major, kernel_minor, kernel_patch) = parse_kernel_release(&release);
    OsInfo {
        sysname,
        release,
        machine,
        kernel_major,
        kernel_minor,
        kernel_patch,
    }
}

fn cstr_array_to_string(buf: &[libc::c_char]) -> String {
    // SAFETY: `libc::uname` guarantees NUL-terminated strings inside `utsname` fields.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn parse_kernel_release(release: &str) -> (u32, u32, u32) {
    let numeric_part = release.split(['-', '+']).next().unwrap_or("0.0.0");
    let mut parts = numeric_part.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

fn probe_btf() -> BtfProbe {
    let path = "/sys/kernel/btf/vmlinux";
    let p = Path::new(path);
    let meta = fs::metadata(p).ok();
    let exists = meta.is_some();
    let readable = fs::File::open(p).is_ok();
    let size_bytes = meta.map(|m| m.len());
    BtfProbe {
        path: path.to_string(),
        exists,
        readable,
        size_bytes,
    }
}

fn probe_cgroup_v2(kernel: (u32, u32, u32)) -> CgroupV2Probe {
    let mount_path = "/sys/fs/cgroup";
    let mounted = statfs(mount_path)
        .map(|s| s.filesystem_type() == CGROUP2_SUPER_MAGIC)
        .unwrap_or(false);

    CgroupV2Probe {
        mount_path: mount_path.to_string(),
        mounted,
        freeze_supported: mounted && kernel >= (5, 2, 0),
        kill_supported: mounted && kernel >= (5, 14, 0),
    }
}

fn probe_ebpf(kernel: (u32, u32, u32)) -> EbpfProbe {
    let cap_eff = read_effective_caps().unwrap_or(0);
    let has_cap = |bit: u32| (cap_eff & (1u64 << bit)) != 0;

    let unprivileged_bpf_disabled =
        fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok());

    let lockdown_mode = fs::read_to_string("/sys/kernel/security/lockdown")
        .ok()
        .and_then(|raw| {
            raw.split_whitespace()
                .find(|tok| tok.starts_with('[') && tok.ends_with(']'))
                .map(|tok| tok.trim_matches(['[', ']']).to_string())
        });

    EbpfProbe {
        ringbuf_supported: kernel >= (5, 8, 0),
        cap_bpf: has_cap(39),
        cap_perfmon: has_cap(38),
        cap_sys_admin: has_cap(21),
        cap_net_admin: has_cap(12),
        unprivileged_bpf_disabled,
        lockdown_mode,
    }
}

fn read_effective_caps() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(hex_str) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(hex_str.trim(), 16).ok();
        }
    }
    None
}

fn probe_landlock() -> LandlockProbe {
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    // SAFETY: Querying Landlock ABI version passes NULL attr, size 0, and VERSION flag.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 1 {
        LandlockProbe {
            supported: true,
            abi_version: u32::try_from(rc).unwrap_or(0),
        }
    } else {
        LandlockProbe {
            supported: false,
            abi_version: 0,
        }
    }
}

fn probe_local_agents() -> AgentInstallProbe {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let exists_in_home = |rel: &str| home.as_ref().map(|h| h.join(rel).exists()).unwrap_or(false);

    AgentInstallProbe {
        claude_code_detected: exists_in_home(".claude") || exists_in_home(".claude/settings.json"),
        mcp_project_config_detected: Path::new(".mcp.json").exists(),
        cursor_detected: exists_in_home(".cursor"),
        codex_detected: exists_in_home(".codex"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ubuntu_kernel_release_strings() {
        assert_eq!(parse_kernel_release("7.0.0-44-generic"), (7, 0, 0));
        assert_eq!(parse_kernel_release("6.8.12+custom"), (6, 8, 12));
    }

    #[test]
    fn diagnostics_runs_without_panicking() {
        let report = run_diagnostics();
        assert!(!report.os.release.is_empty());
    }
}
