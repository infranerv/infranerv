#![no_std]
#![no_main]

use core::ptr;
use core::slice;
use aya_ebpf::EbpfContext;

use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
    bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel_str_bytes,
    bpf_probe_read_user, bpf_probe_read_user_str_bytes,
};
use aya_ebpf::macros::{map, tracepoint};
use aya_ebpf::maps::{Array, HashMap, RingBuf};
use aya_ebpf::programs::TracePointContext;
use infranerv_ebpf_common::{
    AF_INET, AF_INET6, AF_UNIX, CONFIG_IDX_MODE, CONFIG_IDX_SELF_PID, EVENT_KIND_EXEC,
    EVENT_KIND_FILE_OPEN, EVENT_KIND_NET_CONNECT, FILTER_MODE_ALL, MAX_PATH_LEN, RawEbpfEvent,
};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static TARGET_CGROUPS: HashMap<u64, u8> = HashMap::with_max_entries(1024, 0);

#[map]
static CONFIG: Array<u32> = Array::with_max_entries(2, 0);

#[inline(always)]
fn should_trace(pid: u32, cgroup_id: u64) -> bool {
    if let Some(&self_pid) = CONFIG.get(CONFIG_IDX_SELF_PID) {
        if self_pid != 0 && pid == self_pid {
            return false;
        }
    }
    let mode = CONFIG.get(CONFIG_IDX_MODE).copied().unwrap_or(0);
    if mode == FILTER_MODE_ALL {
        return true;
    }
    unsafe { TARGET_CGROUPS.get(&cgroup_id).is_some() }
}

#[inline(always)]
unsafe fn init_event_header(ptr: *mut RawEbpfEvent, kind: u32, pid: u32, tid: u32, cg: u64) {
    ptr::write_bytes(ptr, 0, 1);
    (*ptr).t_mono_ns = bpf_ktime_get_ns();
    (*ptr).cgroup_id = cg;
    (*ptr).pid = pid;
    (*ptr).tid = tid;
    (*ptr).uid = bpf_get_current_uid_gid() as u32;
    (*ptr).kind = kind;
    if let Ok(comm) = bpf_get_current_comm() {
        (*ptr).comm = comm;
    }
}

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    let _ = try_sched_process_exec(ctx);
    0
}

#[inline(always)]
fn try_sched_process_exec(ctx: TracePointContext) -> Result<(), i64> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    let cg = unsafe { bpf_get_current_cgroup_id() };
    if !should_trace(pid, cg) {
        return Ok(());
    }

    // Kernel 7.0 format: __data_loc filename @ 8, pid @ 12, old_pid @ 16
    let data_loc = unsafe { ctx.read_at::<u32>(8)? };
    let old_pid = unsafe { ctx.read_at::<i32>(16)? };
    let offset = (data_loc & 0xFFFF) as usize;

    let Some(mut entry) = EVENTS.reserve::<RawEbpfEvent>(0) else {
        return Ok(());
    };
    let ptr = entry.as_mut_ptr();
    unsafe {
        init_event_header(ptr, EVENT_KIND_EXEC, pid, tid, cg);
        (*ptr).fd_or_old_pid = old_pid;

        if (16..4096).contains(&offset) {
            let src = (ctx.as_ptr() as *const u8).add(offset);
            let dst = slice::from_raw_parts_mut((*ptr).path.as_mut_ptr(), MAX_PATH_LEN);
            match bpf_probe_read_kernel_str_bytes(src, dst) {
                Ok(s) => {
                    (*ptr).path_len = s.len() as u32;
                    (*ptr).path_truncated = u8::from(s.len() + 1 >= MAX_PATH_LEN);
                }
                Err(_) => {
                    (*ptr).read_err = 1;
                }
            }
        } else {
            (*ptr).read_err = 1;
        }
    }
    entry.submit(0);
    Ok(())
}

const SYS_OPENAT: i64 = 257;
const SYS_OPENAT2: i64 = 437;

#[tracepoint(category = "raw_syscalls", name = "sys_enter")]
pub fn sys_enter(ctx: TracePointContext) -> u32 {
    let _ = try_sys_enter_open(ctx);
    0
}

#[inline(always)]
fn try_sys_enter_open(ctx: TracePointContext) -> Result<(), i64> {
    // raw_syscalls/sys_enter format: long id @ 8, unsigned long args[6] @ 16
    let nr = unsafe { ctx.read_at::<i64>(8)? };
    let is_openat2 = if nr == SYS_OPENAT {
        false
    } else if nr == SYS_OPENAT2 {
        true
    } else {
        return Ok(());
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    let cg = unsafe { bpf_get_current_cgroup_id() };
    if !should_trace(pid, cg) {
        return Ok(());
    }

    let dfd = unsafe { ctx.read_at::<u64>(16)? } as i32;
    let filename_ptr = unsafe { ctx.read_at::<u64>(24)? } as *const u8;
    let arg2 = unsafe { ctx.read_at::<u64>(32)? };
    let flags = if is_openat2 {
        let how_size = unsafe { ctx.read_at::<u64>(40)? };
        if arg2 != 0 && how_size >= 8 {
            unsafe { bpf_probe_read_user(arg2 as *const u64).unwrap_or(0) }
        } else {
            0
        }
    } else {
        arg2
    };

    let Some(mut entry) = EVENTS.reserve::<RawEbpfEvent>(0) else {
        return Ok(());
    };
    let ptr = entry.as_mut_ptr();
    unsafe {
        init_event_header(ptr, EVENT_KIND_FILE_OPEN, pid, tid, cg);
        (*ptr).fd_or_old_pid = dfd;
        (*ptr).flags = flags;

        if !filename_ptr.is_null() {
            let dst = slice::from_raw_parts_mut((*ptr).path.as_mut_ptr(), MAX_PATH_LEN);
            match bpf_probe_read_user_str_bytes(filename_ptr, dst) {
                Ok(s) => {
                    (*ptr).path_len = s.len() as u32;
                    (*ptr).path_truncated = u8::from(s.len() + 1 >= MAX_PATH_LEN);
                }
                Err(_) => {
                    (*ptr).read_err = 1;
                }
            }
        } else {
            (*ptr).read_err = 1;
        }
    }
    entry.submit(0);
    Ok(())
}

#[tracepoint(category = "syscalls", name = "sys_enter_connect")]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let _ = try_connect(ctx);
    0
}

#[inline(always)]
fn try_connect(ctx: TracePointContext) -> Result<(), i64> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    let cg = unsafe { bpf_get_current_cgroup_id() };
    if !should_trace(pid, cg) {
        return Ok(());
    }

    // Kernel 7.0 format: fd @ 16, uservaddr @ 24, addrlen @ 32
    let fd = unsafe { ctx.read_at::<u64>(16)? } as i32;
    let addr_ptr = unsafe { ctx.read_at::<u64>(24)? } as *const u8;
    let addrlen = unsafe { ctx.read_at::<u64>(32)? } as usize;

    let Some(mut entry) = EVENTS.reserve::<RawEbpfEvent>(0) else {
        return Ok(());
    };
    let ptr = entry.as_mut_ptr();
    unsafe {
        init_event_header(ptr, EVENT_KIND_NET_CONNECT, pid, tid, cg);
        (*ptr).fd_or_old_pid = fd;

        if !addr_ptr.is_null() && addrlen >= 2 {
            match bpf_probe_read_user(addr_ptr as *const u16) {
                Ok(family) => {
                    (*ptr).addr_family = family;
                    if family == AF_INET && addrlen >= 8 {
                        if let Ok(raw) = bpf_probe_read_user(addr_ptr as *const [u8; 8]) {
                            (*ptr).dst_port = u16::from_be_bytes([raw[2], raw[3]]);
                            (*ptr).dst_ip[0] = raw[4];
                            (*ptr).dst_ip[1] = raw[5];
                            (*ptr).dst_ip[2] = raw[6];
                            (*ptr).dst_ip[3] = raw[7];
                        } else {
                            (*ptr).read_err = 1;
                        }
                    } else if family == AF_INET6 && addrlen >= 24 {
                        if let Ok(raw) = bpf_probe_read_user(addr_ptr as *const [u8; 24]) {
                            (*ptr).dst_port = u16::from_be_bytes([raw[2], raw[3]]);
                            ptr::copy_nonoverlapping(raw[8..24].as_ptr(), (*ptr).dst_ip.as_mut_ptr(), 16);
                        } else {
                            (*ptr).read_err = 1;
                        }
                    } else if family == AF_UNIX && addrlen >= 3 {
                        let sun_path = addr_ptr.add(2);
                        let dst = slice::from_raw_parts_mut((*ptr).path.as_mut_ptr(), MAX_PATH_LEN);
                        if let Ok(s) = bpf_probe_read_user_str_bytes(sun_path, dst) {
                            (*ptr).path_len = s.len() as u32;
                            (*ptr).path_truncated = u8::from(s.len() + 1 >= MAX_PATH_LEN);
                        }
                    }
                }
                Err(_) => {
                    (*ptr).read_err = 1;
                }
            }
        }
    }
    entry.submit(0);
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 13] = *b"Dual BSD/GPL\0";
