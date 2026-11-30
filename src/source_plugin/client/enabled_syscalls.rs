use anyhow::{Context, Result, anyhow};
use aya::maps::{Array, Map, MapData};
use libscap_bindings::syscall_table;
use libscap_bindings::types::ppm_sc_code;
use libscap_bindings::types::ppm_sc_code as syscall_codes;
use log::{debug, info};
use std::collections::HashSet;
use std::fs;

/// Falco (running on the host) does not pin the bpf map it creates on launch containing
/// the syscalls its filtering engine cares about.
/// So, we have to find the falco `pid` and scan `/proc/` on the host,
/// to figure out the correct bpf map id, and then filter by the name.
fn find_interesting_syscalls_map() -> Result<Map> {
    let falco_pid = find_process_by_name("falco")?;
    debug!("found Falco PID: {}", falco_pid);

    let maps = get_map_ids_for_pid(falco_pid)?;

    for map_id in maps {
        if let Ok(map_data) = MapData::from_id(map_id)
            && let Ok(info) = map_data.info()
        {
            let name = info
                .name_as_str()
                .ok_or(anyhow!("could not parse mapname"))?;

            debug!("found falco-owned map ID {}: {}", map_id, name);

            if name.contains("interesting_sys") {
                debug!("found falco enabled syscall map on host: {}", map_id);
                return Ok(Map::Array(map_data));
            }
        }
    }

    anyhow::bail!("map not found")
}

fn get_map_ids_for_pid(pid: u32) -> Result<Vec<u32>> {
    let fdinfo_dir = format!("/proc/{}/fdinfo", pid);
    let mut map_ids = Vec::new();

    for entry in
        fs::read_dir(&fdinfo_dir).context(format!("couldn't read procdir for pid{}", pid))?
    {
        let entry = entry?;

        if let Ok(fdinfo_content) = fs::read_to_string(entry.path()) {
            if !fdinfo_content.contains("map_id:") {
                continue;
            }

            for line in fdinfo_content.lines() {
                if let Some(val) = line.strip_prefix("map_id:")
                    && let Ok(id) = val.trim().parse::<u32>()
                {
                    map_ids.push(id);
                    break;
                }
            }
        }
    }

    Ok(map_ids)
}

fn find_process_by_name(name: &str) -> Result<u32> {
    for entry in fs::read_dir("/proc").context("couldn't read /proc")? {
        let entry = entry?;
        let path = entry.path();

        if let Some(file_name) = path.file_name()
            && let Some(pid_str) = file_name.to_str()
            && let Ok(pid) = pid_str.parse::<u32>()
        {
            let comm_path = path.join("comm");
            if let Ok(comm) = fs::read_to_string(comm_path)
                && comm.trim() == name
            {
                return Ok(pid);
            }
        }
    }

    anyhow::bail!(format!("Process '{}' not found", name))
}

pub fn read_enabled_syscalls() -> Result<HashSet<u32>> {
    let map = find_interesting_syscalls_map()?;

    // Convert Map enum to typed Array
    let array: Array<_, u8> =
        Array::try_from(map).context("couldn't read interesting syscalls map")?;

    // The map is indexed by the kernel's native syscall number, not by `ppm_sc` code.
    let enabled = enabled_native_ids((0u32..array.len()).map(|id| array.get(&id, 0).unwrap_or(0)));

    let ppm_sc = native_to_ppm_sc(&enabled, syscall_table::NATIVE);
    info!(
        "read {} enabled native syscalls, {} as ppm_sc codes",
        enabled.len(),
        ppm_sc.len()
    );

    Ok(ppm_sc)
}

/// The native syscall numbers marked interesting in Falco's map, given the map's values in
/// index order (index = native syscall number, non-zero = interesting).
fn enabled_native_ids(values: impl IntoIterator<Item = u8>) -> HashSet<u32> {
    (0u32..)
        .zip(values)
        .filter(|&(_, value)| value != 0)
        .map(|(native_id, _)| native_id)
        .collect()
}

/// Converts native syscall numbers to libscap `ppm_sc` codes with libscap's own table
/// (`g_syscall_table`, the one Falco fills its map from), as `scap_native_id_to_ppm_sc` does.
/// `table` is the table for the host's architecture (`syscall_table::NATIVE`). Numbers libscap
/// has no code for are skipped.
fn native_to_ppm_sc(native: &HashSet<u32>, table: &[ppm_sc_code]) -> HashSet<u32> {
    native
        .iter()
        .filter_map(|&native_id| {
            let code = syscall_table::lookup(table, native_id);
            if code.is_none() {
                debug!("no ppm_sc code for native syscall {native_id}");
            }
            code.map(|code| code as u32)
        })
        .collect()
}

/// The syscall set we ask zones for when not mirroring the host's set: the zone's own
/// default set (protect `crates/zone/src/kernel_events.rs`, unchanged from v1.13.1 to
/// v1.13.4) plus process exit, which the default set lacks. Without process exit, the
/// thread table never drops a thread, so it grows for as long as Falco runs and stale
/// entries mislabel reused PIDs.
pub fn default_zone_syscalls() -> Vec<u32> {
    [
        syscall_codes::PPM_SC_ACCEPT,
        syscall_codes::PPM_SC_ACCEPT4,
        syscall_codes::PPM_SC_BIND,
        syscall_codes::PPM_SC_BPF,
        syscall_codes::PPM_SC_CAPSET,
        syscall_codes::PPM_SC_CHDIR,
        syscall_codes::PPM_SC_CHMOD,
        syscall_codes::PPM_SC_CHROOT,
        syscall_codes::PPM_SC_CLONE,
        syscall_codes::PPM_SC_CLONE3,
        syscall_codes::PPM_SC_CLOSE,
        syscall_codes::PPM_SC_CONNECT,
        syscall_codes::PPM_SC_COPY_FILE_RANGE,
        syscall_codes::PPM_SC_CREAT,
        syscall_codes::PPM_SC_DUP,
        syscall_codes::PPM_SC_DUP2,
        syscall_codes::PPM_SC_DUP3,
        syscall_codes::PPM_SC_EVENTFD,
        syscall_codes::PPM_SC_EVENTFD2,
        syscall_codes::PPM_SC_EXECVE,
        syscall_codes::PPM_SC_EXECVEAT,
        syscall_codes::PPM_SC_FCHDIR,
        syscall_codes::PPM_SC_FCHMOD,
        syscall_codes::PPM_SC_FCHMODAT,
        syscall_codes::PPM_SC_FCNTL,
        syscall_codes::PPM_SC_FLOCK,
        syscall_codes::PPM_SC_FORK,
        syscall_codes::PPM_SC_INOTIFY_INIT,
        syscall_codes::PPM_SC_INOTIFY_INIT1,
        syscall_codes::PPM_SC_IOCTL,
        syscall_codes::PPM_SC_KILL,
        syscall_codes::PPM_SC_LINK,
        syscall_codes::PPM_SC_LINKAT,
        syscall_codes::PPM_SC_LISTEN,
        syscall_codes::PPM_SC_MKDIR,
        syscall_codes::PPM_SC_MKDIRAT,
        syscall_codes::PPM_SC_MOUNT,
        syscall_codes::PPM_SC_OPEN,
        syscall_codes::PPM_SC_OPEN_BY_HANDLE_AT,
        syscall_codes::PPM_SC_OPENAT,
        syscall_codes::PPM_SC_OPENAT2,
        syscall_codes::PPM_SC_PIPE,
        syscall_codes::PPM_SC_PIPE2,
        syscall_codes::PPM_SC_PRLIMIT64,
        syscall_codes::PPM_SC_PTRACE,
        syscall_codes::PPM_SC_QUOTACTL,
        syscall_codes::PPM_SC_RECVFROM,
        syscall_codes::PPM_SC_RECVMSG,
        syscall_codes::PPM_SC_RENAME,
        syscall_codes::PPM_SC_RENAMEAT,
        syscall_codes::PPM_SC_RENAMEAT2,
        syscall_codes::PPM_SC_RMDIR,
        syscall_codes::PPM_SC_SECCOMP,
        syscall_codes::PPM_SC_SENDMMSG,
        syscall_codes::PPM_SC_SENDTO,
        syscall_codes::PPM_SC_SETGID,
        syscall_codes::PPM_SC_SETNS,
        syscall_codes::PPM_SC_SETPGID,
        syscall_codes::PPM_SC_SETRESGID,
        syscall_codes::PPM_SC_SETRESUID,
        syscall_codes::PPM_SC_SETRLIMIT,
        syscall_codes::PPM_SC_SETSID,
        syscall_codes::PPM_SC_SETSOCKOPT,
        syscall_codes::PPM_SC_SETUID,
        syscall_codes::PPM_SC_SHUTDOWN,
        syscall_codes::PPM_SC_SIGNALFD,
        syscall_codes::PPM_SC_SIGNALFD4,
        syscall_codes::PPM_SC_SOCKET,
        syscall_codes::PPM_SC_SOCKETPAIR,
        syscall_codes::PPM_SC_SYMLINK,
        syscall_codes::PPM_SC_SYMLINKAT,
        syscall_codes::PPM_SC_TGKILL,
        syscall_codes::PPM_SC_TIMERFD_CREATE,
        syscall_codes::PPM_SC_TKILL,
        syscall_codes::PPM_SC_UMOUNT2,
        syscall_codes::PPM_SC_UNLINK,
        syscall_codes::PPM_SC_UNLINKAT,
        syscall_codes::PPM_SC_UNSHARE,
        syscall_codes::PPM_SC_USERFAULTFD,
        syscall_codes::PPM_SC_VFORK,
        syscall_codes::PPM_SC_SCHED_PROCESS_EXIT,
    ]
    .into_iter()
    .map(|code| code as u32)
    .collect()
}

/// The syscall set we ask zones for in mirror mode: our default set plus whatever was read
/// from Falco's map, or the default set alone if the map could not be read.
///
/// The default set is always included: Falco's map never holds tracepoints (so no process
/// exit), and a Falco rule set that doesn't use execve, clone or openat would otherwise stop
/// zones reporting new processes and opened files, which the thread table needs.
pub fn mirror_mode_syscalls(mirrored: Option<HashSet<u32>>) -> Vec<u32> {
    let mut set: HashSet<u32> = default_zone_syscalls().into_iter().collect();
    set.extend(mirrored.unwrap_or_default());
    let mut set: Vec<u32> = set.into_iter().collect();
    set.sort_unstable();
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(list: &[ppm_sc_code]) -> HashSet<u32> {
        list.iter().map(|code| *code as u32).collect()
    }

    // This host's own syscall numbers (from libc) map to the right codes.
    #[test]
    fn native_syscall_numbers_map_to_ppm_sc_codes() {
        let native: HashSet<u32> = [libc::SYS_openat, libc::SYS_clone3, libc::SYS_execve]
            .into_iter()
            .map(|nr| nr as u32)
            .collect();
        assert_eq!(
            native_to_ppm_sc(&native, syscall_table::NATIVE),
            codes(&[
                syscall_codes::PPM_SC_OPENAT,
                syscall_codes::PPM_SC_CLONE3,
                syscall_codes::PPM_SC_EXECVE,
            ])
        );
    }

    // Same numbers, different syscalls: x86_64 and arm64 number syscalls differently, and
    // arm64 calls 79 `newfstatat` (a name match against another crate's table got it wrong).
    #[test]
    fn numbering_follows_the_architecture() {
        let native = HashSet::from([56, 79, 221, 257]);
        assert_eq!(
            native_to_ppm_sc(&native, &syscall_table::X86_64),
            codes(&[
                syscall_codes::PPM_SC_CLONE,
                syscall_codes::PPM_SC_GETCWD,
                syscall_codes::PPM_SC_FADVISE64,
                syscall_codes::PPM_SC_OPENAT,
            ])
        );
        assert_eq!(
            native_to_ppm_sc(&native, &syscall_table::AARCH64),
            codes(&[
                syscall_codes::PPM_SC_OPENAT,
                syscall_codes::PPM_SC_NEWFSTATAT,
                syscall_codes::PPM_SC_EXECVE,
                // 257 has no libscap code on arm64, so it is skipped.
            ])
        );
    }

    // Syscalls added after 460 (mseal, the *xattrat family, file_getattr/file_setattr) must
    // not be dropped.
    #[test]
    fn newest_syscalls_are_kept() {
        let native = HashSet::from([462, 463, 468, 469]);
        let expected = codes(&[
            syscall_codes::PPM_SC_MSEAL,
            syscall_codes::PPM_SC_SETXATTRAT,
            syscall_codes::PPM_SC_FILE_GETATTR,
            syscall_codes::PPM_SC_FILE_SETATTR,
        ]);
        assert_eq!(native_to_ppm_sc(&native, &syscall_table::X86_64), expected);
        assert_eq!(native_to_ppm_sc(&native, &syscall_table::AARCH64), expected);
    }

    // Numbers libscap has no code for (gaps, out of range) are skipped, not guessed.
    #[test]
    fn unknown_native_numbers_are_skipped() {
        // 2 = open on x86_64; arm64 has no open(2), so 1024 is past every table.
        let native = HashSet::from([2, 1024, u32::MAX]);
        assert_eq!(
            native_to_ppm_sc(&native, &syscall_table::X86_64),
            codes(&[syscall_codes::PPM_SC_OPEN])
        );
        assert!(native_to_ppm_sc(&HashSet::from([1024]), &syscall_table::AARCH64).is_empty());
    }

    // The map's values are read by index: index = native number, non-zero = interesting.
    #[test]
    fn enabled_native_ids_reads_the_map_by_index() {
        let mut values = vec![0u8; 300];
        values[59] = 1;
        values[257] = 1;
        values[299] = 7; // any non-zero value counts
        assert_eq!(enabled_native_ids(values), HashSet::from([59, 257, 299]));
        assert!(enabled_native_ids(vec![0u8; 10]).is_empty());
        assert!(enabled_native_ids(Vec::new()).is_empty());
    }

    // End to end on an x86_64-shaped map: Falco marks execve (59) and openat (257), and we
    // get their codes, not 59 and 257 read as codes.
    #[test]
    fn falco_map_to_ppm_sc_codes() {
        let mut values = vec![0u8; syscall_table::X86_64.len()];
        values[59] = 1;
        values[257] = 1;
        let got = native_to_ppm_sc(&enabled_native_ids(values), &syscall_table::X86_64);
        assert_eq!(
            got,
            codes(&[syscall_codes::PPM_SC_EXECVE, syscall_codes::PPM_SC_OPENAT])
        );
    }

    // Every zone-default syscall survives the trip native number -> code, on both
    // architectures, so mirror mode never silently loses one of them.
    #[test]
    fn zone_default_syscalls_round_trip_through_native_numbers() {
        for (arch, table) in [
            ("x86_64", &syscall_table::X86_64[..]),
            ("aarch64", &syscall_table::AARCH64[..]),
        ] {
            let mut checked = 0;
            for code in default_zone_syscalls() {
                // Not a syscall on this architecture (e.g. open on arm64) or a tracepoint.
                let Some(native_id) = table.iter().position(|c| *c as u32 == code) else {
                    continue;
                };
                let native = HashSet::from([native_id as u32]);
                assert_eq!(
                    native_to_ppm_sc(&native, table),
                    HashSet::from([code]),
                    "{arch} {code}"
                );
                checked += 1;
            }
            // Guards against the loop quietly checking nothing.
            assert!(checked >= 60, "{arch}: only {checked} syscalls checked");
        }
    }

    #[test]
    fn default_zone_syscalls_track_process_lifecycle() {
        let set = default_zone_syscalls();
        for code in [
            syscall_codes::PPM_SC_SCHED_PROCESS_EXIT,
            syscall_codes::PPM_SC_CLONE,
            syscall_codes::PPM_SC_CLONE3,
            syscall_codes::PPM_SC_FORK,
            syscall_codes::PPM_SC_VFORK,
            syscall_codes::PPM_SC_EXECVE,
            syscall_codes::PPM_SC_EXECVEAT,
        ] {
            assert!(set.contains(&(code as u32)), "{code:?} missing");
        }
        assert_eq!(set.len(), 81);
    }

    #[test]
    fn mirror_mode_always_includes_the_default_set() {
        let default: HashSet<u32> = default_zone_syscalls().into_iter().collect();

        // Map unreadable: the default set.
        let set: HashSet<u32> = mirror_mode_syscalls(None).into_iter().collect();
        assert_eq!(set, default);

        // Codes read from Falco's map (here mseal and getcwd, not in the default set) are
        // added to the default set, never sent instead of it.
        let mirrored = codes(&[syscall_codes::PPM_SC_MSEAL, syscall_codes::PPM_SC_GETCWD]);
        assert!(mirrored.is_disjoint(&default));
        let set: HashSet<u32> = mirror_mode_syscalls(Some(mirrored.clone()))
            .into_iter()
            .collect();
        assert!(set.is_superset(&default));
        assert!(set.is_superset(&mirrored));
        assert_eq!(set.len(), default.union(&mirrored).count());
    }
}
