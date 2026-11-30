# Design: zone process tracking (issue #154)

Status: proposed, 2026-11-20. Fixes
[edera-dev/falco_plugin#154](https://github.com/edera-dev/falco_plugin/issues/154).

## Problem

Zone `open` events reached Falco with `fd.name=NA`, `proc.exe=NA` and
`evt.res=<NA>`. Events from processes started after the zone snapshot were
logged as `no thread found ... dropping event`. No file rule on `edera_zone`
could fire.

## Root cause

Captured on a Xen worker (Edera 1.13.1, Falco 0.45.2) with a diagnostic build:

1. Every zone syscall event arrives with `event_category = "EC_TRACEPOINT"`.
2. `parsers::has_retval()` required `SYSCALL` or `EC_METAEVENT` in that string,
   so it returned false for every event, even though the return value was
   present (`retval=3` on the `/etc/shadow` open).
3. Every handler then treated the syscall as failed. Clone and fork children,
   including the child-side events that did arrive, were never added. `execve`
   never set the process; `open` never recorded the fd. The thread table stayed
   at its snapshot size (25 entries).

The wrong label comes from the zone. protect
`crates/libscap-rs/src/wrapper/scap/mod.rs` formats `ppm_event_info.category`
with `{:?}`. The value is a C bit set (`EC_FILE | EC_SYSCALL`), but
libscap-bindings types it as a Rust enum, so a combined value is not a valid
variant and prints as a wrong name.

## Changes

### 1. Return values come from the event, not the category string

`has_retval()` is true for any exit event with parameters, except
`PPME_GENERIC_X`. libsinsp also checks the category bits from its static event
table. Every exit event libscap defines is a syscall or metaevent exit whose
first parameter is the return value, so the result is the same. The plugin is
built without libscap's event table (`default-features = false`), so it can't
check the bits itself, and the zone's string can't be trusted.

### 2. Threads leave the table without process exits

With the return-value fix, every new process is added. A thread leaves the
table on a process-exit event, and the zone default syscall set up to Protect
v1.13.x has none. So the table would grow for as long as Falco runs (about 850
threads a minute under load on a 1.13.1 worker), and stale entries would
mislabel reused PIDs.

An earlier version of this PR asked zones for an explicit set with process exit
(change 4, now reverted). On Protect 1.13.x some explicit sets leave a zone
silent, and one stream's set changes what every reader of that zone gets (see
change 4), so the plugin no longer sends one. Instead:

- [edera-dev/protect#5079](https://github.com/edera-dev/protect/pull/5079) adds
  `PPM_SC_SCHED_PROCESS_EXIT` to the zone default set, so new zones report
  exits without the plugin asking.
- Until every supported zone does, the thread table has an **idle purge**
  (`ZoneInfo::note_activity`, `purge_idle_threads`), as suggested in review:
  - It only runs in a zone that has never sent a process exit. The first exit
    turns it off for that zone, and exits do the cleanup from then on.
  - Once a minute of zone time, it takes out threads with no events for
    `idle_thread_timeout_secs` (plugin config, default 300, 0 = off).
  - Threads are **parked, not forgotten**. A parked thread that sends an
    event is put back before the event is processed, with its exe, fds and
    parent, and so are its parked parents and process leader. A process that
    is alive but quiet for longer than the timeout keeps its context, and its
    later file opens and connections still match rules.
  - A thread is never parked while anything related is active: a thread of
    the same process (idle main thread, busy workers), a child (a shell
    waiting on a busy command), or any descendant.
  - **Caps:** at most 4,096 threads stay parked per zone, and 32,768 across
    all zones. A thread entry costs about 3.5 KB, so that is about 14 MB per
    zone and 115 MB in total. (Measured on w8: a zone at the old 8,192 cap
    added about 28 MB to Falco, and 4 such zones added 107 MB.) Past the
    node-wide cap, the zones with the most parked threads give up threads
    first; a zone with few keeps them.
  - **What a cap drops first.** In a busy zone that never reports exits, almost
    everything parked is a short-lived process that has already exited. So a
    cap drops **unprotected** threads first, longest parked first, and only
    then protected ones. Protected means likely alive and worth keeping: from
    the zone snapshot, has forked children (a shell, a supervisor), or was
    active for at least 1 s. A quiet shell survives any amount of churn from
    `/bin/true`-style processes.
  - **Recovery.** If a cap has dropped threads in a zone and an event then
    arrives from a thread the table doesn't know, the thread may be a live
    process that was dropped. The plugin reconnects that zone's stream
    (as it does after CPU hotplug), and the zone's fresh thread snapshot
    brings back every live process and clears out dead ones, like libsinsp's
    `/proc` rescans. At most once per 5 minutes of zone time per zone. The
    triggering event itself is lost, and events during the reconnect may be.

### 3. Children move to the reaper on exit

`parse_thread_exit()` meant to reparent the exiting thread's children, but it
compared each thread's `ptid` with its own `tid`, so nothing moved. The next
purge then deleted running children whose parent had exited. This code never
ran before because no exit events arrived. It now matches libsinsp: children
of the exiting thread get the event's reaper tid, or no parent.

### 4. No syscall list for released daemons (reverted)

An earlier version of this PR hand-added the old top-level `enabled_syscalls`
field (tag 2), which daemons up to v1.13.x read, so they would get the plugin's
set with process exit. That worked in the 1.13.1 Xen soak below, but in a field
test on Edera 1.13.5 / Falco 0.45.2 (AKS) rules stopped firing completely (0 of
34). With that change reverted, 34 of 34 fired.

What we know about the zone side
([protect#5151](https://github.com/edera-dev/protect/issues/5151)), from tests
on standard Edera 1.13.5 KVM (kubeadm-dev w8, 2026-12-01):

- **Some sets silence a zone.** `protect zone kernel-events stream -e 5` (just
  `PPM_SC_OPEN`), with no other reader on the zone, returns events for about
  1 s, then nothing while the workload keeps running. The zone recovers once
  every stream to it has closed.
- **Not every set does.** The plugin's own 81-code set plus process exit (the
  old change 4) fired 121 of 121 in 20 minutes on w8, and 30 of 30 on a zone
  that already existed when Falco started (events arrived up to 3 minutes late,
  then caught up). Why the AKS test got 0 of 34 is still unknown.
- **One stream's set affects every stream.** A zone has a single libscap
  capture shared by all streams (`get_or_create_capture`), so a set sent by
  any reader applies to all of them until the last stream disconnects. A 15 s
  `protect … -e 197` stream stopped Falco's events from that zone for good; a
  CLI stream with no set did not.

A possible cause is in the zone. It applies a set by toggling each of about
450 `ppm_sc` codes one by one, and each toggle makes libscap re-apply the whole
set (`pman_enforce_sc_set`). There, the first program that fails to attach
skips every step after it, including the sys_exit dispatcher, and the zone
only logs `error toggling syscall`. Not yet confirmed. Because the results
depend on the set and the capture is shared, the plugin should not send sets
until protect applies them reliably and per stream.

So the tag 2 field is gone again, and the plugin sends every zone an empty set
(`source` with no syscalls), which every daemon reads as "zone default". A test
checks that a v1.13.x daemon sees no list.

**Stop-gap for mirror mode:** `SEND_SYSCALL_LISTS` (in
`src/source_plugin/client/mod.rs`) is off, so mirror mode's set isn't sent
either, not even in `source`. Released daemons ignore `source`, but a future
daemon that reads it could hit the zone bug, and mirror-mode users could get
no zone events with no error. Mirror mode still reads Falco's map and logs a
warning that the set isn't applied. Turn `SEND_SYSCALL_LISTS` back on once
supported protect versions apply a list correctly; the test
`no_syscall_list_is_sent_while_lists_are_off` must change with it.

An earlier repro used `-e 197` (`PPM_SC_OPENAT`), but the test workload's
busybox `cat` calls `open`, not `openat`, so that test could not show file
events either way. The `-e 5` result above replaces it.

## Not changed

- **Mirror mode sent the wrong syscall set** ([#165](https://github.com/edera-dev/falco_plugin/issues/165)):
  it read Falco's `interesting_syscalls_table_64bit` map, which is indexed by
  native syscall number, as `ppm_sc` codes. **Fixed in
  [#167](https://github.com/edera-dev/falco_plugin/pull/167)**: the plugin converts
  the numbers with libscap's own table (`g_syscall_table`, exposed as
  `libscap_bindings::syscall_table` by
  [libscap-bindings#120](https://github.com/edera-dev/libscap-bindings/pull/120)), the
  same table Falco fills the map from, so it is correct on every architecture libscap
  supports, including syscalls added after 460. The converted set is the default
  set plus Falco's (Falco's map never holds tracepoints such as process exit).
  While `SEND_SYSCALL_LISTS` is off (change 4) it is not sent; once it is on, it
  goes in `source` only, which released daemons ignore, so the zone problems in
  change 4 need fixing in protect first.
- **`evt.category` and `evt.count.error.memory`** still show the zone's wrong
  string until zones send correct categories (protect fix below).
- **Lost exit events** (ring-buffer drops) still leave entries behind. libsinsp
  covers this with periodic `/proc` rescans; the zone snapshot on reconnect is
  the nearest equivalent here. The 24-hour soak showed no buildup (see
  Verification).

## protect changes (separate PRs)

- [edera-dev/protect#5078](https://github.com/edera-dev/protect/pull/5078),
  `fix(libscap-rs): send syscall event category and flags as bit sets`, reads
  the raw bits and formats them as libscap writes them (`EC_FILE | EC_SYSCALL`).
  It fixes `evt.category` for new zones.
- [edera-dev/protect#5079](https://github.com/edera-dev/protect/pull/5079),
  `fix(zone): include process exit in the default syscall set`, adds
  `PPM_SC_SCHED_PROCESS_EXIT` to the zone default, which removes the need for
  the plugin's copy (see the plan above).

This plugin change does not depend on either one: without #5079 the idle purge
keeps the table bounded.

## Verification

The stress test and soak below ran with the explicit set (old change 4) on
1.13.1, where zones reported exits. The idle purge and the empty-set request
are covered by unit tests (75 pass on x86_64: parking, restoring with parents,
keeping leaders and parents of busy threads, off once exits arrive, off at 0,
the parked cap, and a 30-minute no-exit run that stays bounded).

- A/B on standard Edera 1.13.5 KVM (kubeadm-dev w8, Falco 0.45.2, 2026-12-01),
  20 minutes per build. Workload: `cat /etc/shadow` every 10 s, 16 short-lived
  processes a second, and a process that sleeps 900 s (past the 600 s idle
  timeout) and then reads `/etc/shadow` once. Results:
  - shipped 0.0.1: 0 of 121 fires, 20,677 dropped events
  - this change: 121 of 121, no NA process fields; the quiet process matched
    as `process=head parent=sh`, so parking and restoring work in a real zone
  - #167 with mirror on: 121 of 121

- Unit tests (64 pass on arm64 and x86_64): return values with any category
  string; a replay of the captured sequence (fork child in a PID namespace,
  `execve cat`, `open /etc/shadow`); exited children leaving the table; running
  children surviving their parent; reused PIDs reporting the new program. The
  replay and reparent tests fail on the old code.
- On one Xen worker (Edera 1.13.1, Falco 0.45.2), 2026-11-20 to 2026-11-21:
  1. Stress test, 30 minutes at about 1,000 short-lived processes per minute
     (about 28,000 total): exits matched execs in every 5-minute window, the
     table held at 27, and Falco RSS went from 100.2 MB to 102.9 MB.
  2. PID reuse: zones allow PIDs up to 4,194,304, so a test run can't make
     them wrap. Covered by unit tests instead (normal exit, and a missed exit).
  3. 24-hour soak, about 100 processes per minute plus `cat /etc/shadow` every
     10 minutes: Falco RSS stayed between 102.2 and 104.5 MB (102.3 MB at the
     end), the table stayed at 26 to 27, exits matched execs in every window,
     the rule fired every 10 minutes with `process=cat`, and Falco never
     restarted. When a second test zone shut down, its threads left the table.
