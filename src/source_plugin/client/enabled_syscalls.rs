use anyhow::{Context, Result, anyhow};
use aya::maps::{Array, Map, MapData};
use libscap_bindings::syscall_table;
use libscap_bindings::types::ppm_sc_code;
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

#[cfg(test)]
mod tests {
    use super::*;
    use libscap_bindings::types::ppm_sc_code as syscall_codes;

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
}
