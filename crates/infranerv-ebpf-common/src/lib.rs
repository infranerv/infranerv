#![no_std]

pub const MAX_PATH_LEN: usize = 192;
pub const COMM_LEN: usize = 16;

pub const EVENT_KIND_EXEC: u32 = 1;
pub const EVENT_KIND_FILE_OPEN: u32 = 2;
pub const EVENT_KIND_NET_CONNECT: u32 = 3;

/// Default zero-initialized CONFIG[0]: fail closed, only trace cgroups in TARGET_CGROUPS.
pub const FILTER_MODE_CGROUP_ALLOWLIST: u32 = 0;
/// Explicit opt-in smoke-test mode: trace all cgroups (except CONFIG[1] self PID).
pub const FILTER_MODE_ALL: u32 = 1;

pub const CONFIG_IDX_MODE: u32 = 0;
pub const CONFIG_IDX_SELF_PID: u32 = 1;

pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// Fixed 280-byte ABI struct (align 8, zero implicit padding) emitted through BPF RingBuf.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawEbpfEvent {
    pub t_mono_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub kind: u32,
    pub flags: u64,
    pub fd_or_old_pid: i32,
    pub addr_family: u16,
    pub dst_port: u16,
    pub dst_ip: [u8; 16],
    pub comm: [u8; COMM_LEN],
    pub path_len: u32,
    pub path_truncated: u8,
    pub read_err: u8,
    pub _pad: [u8; 2],
    pub path: [u8; MAX_PATH_LEN],
}
