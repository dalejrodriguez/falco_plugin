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
  - **No recovery by reconnecting.** An earlier version reconnected a zone's
    stream for a fresh snapshot when an event came from a dropped thread. Review
    pointed out that any unprivileged process in the zone could trigger that
    (churn until a cap drops threads, then wake a dropped one) and so open a
    monitoring gap for the whole zone. It was removed: a dropped thread's later
    events just have no process context until it forks or execs, and nothing a
    zone sends makes the plugin drop or reconnect its stream.
- **Live-table caps**, in every zone whether or not it reports exits, so a
  misbehaving zone can't use the table to exhaust the host's Falco
  (`ZoneInfo::trim_live_threads`, `ThreadState::cap_live_threads_total`):
  - At most 16,384 threads per zone (about 57 MB) and 65,536 across all zones
    (about 230 MB). The idle purge and exit events normally keep tables far
    below this; the caps only matter for a zone that forks faster than they
    clear threads, or sends an oversized snapshot.
  - Past a cap, the table is trimmed to 7/8 of it, so a zone that keeps forking
    pays for a trim once per 1/8 of the cap, not on every event.
  - What goes first: unprotected threads (the same rule as the parked cap: not
    from the snapshot, no children, active for under 1 s), then protected ones;
    within each, threads without children first, then least recently active
    first. So a flood of short-lived children mostly pushes out its own churn,
    not an idle shell or service. The thread of the event being processed stays,
    with its process leader and parents. Past the node-wide cap, the zones with
    the most threads give up threads first (the same sharing as the parked cap);
    a quiet zone keeps its own.
  - Dropped threads are gone for good (not parked), so the caps bound memory.
  - Each time a zone hits its cap, the plugin logs a warning (at most once a
    minute of zone time per zone, with the count dropped since the last one):
    a zone with this many live threads is itself worth seeing.
  - **What a cap can't prevent.** Any fixed cap can be gamed from inside the
    zone: a process that stays unprotected (no children, quiet) can be pushed
    out by a flood and then act with no process context. Refusing new entries
    instead would leave the flood's newest processes without context. A cap
    bounds memory at the cost of context for some events; the ordering above
    and the warning make that cost fall on the flood and make it visible. A
    possible follow-up is a field marking events from threads a cap dropped, so
    a rule can alert on them.

### 3. Children move to the reaper on exit

`parse_thread_exit()` meant to reparent the exiting thread's children, but it
compared each thread's `ptid` with its own `tid`, so nothing moved. The next
purge then deleted running children whose parent had exited. This code never
ran before because no exit events arrived. It now matches libsinsp: children
of the exiting thread get the event's reaper tid, or no parent.

### 4. The old syscall-list field (reverted)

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

So the tag 2 field is gone again. The plugin ships in lockstep with protect
releases, so it carries no handling for older daemons: the request is the same
as on main. By default it sends no list (the zone default). Mirror mode
(`mirror_host_syscalls`, opt-in) sends Falco's set in `source`, so until
protect#5151 is fixed in the release it ships with, mirror mode can hit the
zone problems above.

An earlier repro used `-e 197` (`PPM_SC_OPENAT`), but the test workload's
busybox `cat` calls `open`, not `openat`, so that test could not show file
events either way. The `-e 5` result above replaces it.

## Not changed

- **Mirror mode sends the wrong syscall set** ([#165](https://github.com/edera-dev/falco_plugin/issues/165)),
  fixed separately in [#167](https://github.com/edera-dev/falco_plugin/pull/167). The
  zone problems in change 4 affect mirror mode until protect fixes them.
- **`evt.category` and `evt.count.error.memory`** still show the zone's wrong
  string until zones send correct categories (protect fix below).
- **Lost exit events** (ring-buffer drops) still leave entries behind. libsinsp
  covers this with periodic `/proc` rescans; here the live-table caps bound
  them, and a zone snapshot (after CPU hotplug) replaces the table. The
  24-hour soak showed no buildup (see Verification).

## protect changes (separate PRs)

- [edera-dev/protect#5078](https://github.com/edera-dev/protect/pull/5078),
  `fix(libscap-rs): send syscall event category and flags as bit sets`, reads
  the raw bits and formats them as libscap writes them (`EC_FILE | EC_SYSCALL`).
  It fixes `evt.category` for new zones.
- [edera-dev/protect#5079](https://github.com/edera-dev/protect/pull/5079),
  `fix(zone): include process exit in the default syscall set`, adds
  `PPM_SC_SCHED_PROCESS_EXIT` to the zone default. The plugin keeps no copy of
  the zone's default set; by default it sends zones no list (see change 4).

This plugin change does not depend on either one: without #5079 the idle purge
keeps the table bounded.

## Verification

The stress test and soak below ran with the explicit set (old change 4) on
1.13.1, where zones reported exits. The idle purge is covered by unit tests (75 pass on x86_64: parking, restoring with parents,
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
