// SPDX-License-Identifier: GPL-2.0
// scx_imperator - sched_ext scheduler applying CAKE bufferbloat concepts to CPU scheduling

mod calibrate;
mod stats;
mod topology;
mod tui;

use core::sync::atomic::Ordering;
use std::os::fd::AsRawFd;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use log::{info, warn};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
#[allow(non_camel_case_types, non_upper_case_globals, dead_code)]
mod bpf_intf {
    include!(concat!(env!("OUT_DIR"), "/bpf_intf.rs"));
}
#[allow(non_camel_case_types, non_upper_case_globals, dead_code)]
mod bpf_skel {
    include!(concat!(env!("OUT_DIR"), "/bpf_skel.rs"));
}
use bpf_skel::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Profile {
    /// Minimum-latency competitive FPS profile. Tightest T0/T1/T2 thresholds
    /// of any profile; trades smooth long-tail frame pacing for the lowest
    /// possible worst-case input/render latency.
    Esports,
    /// Default desktop-gaming profile (`sudo scx_imperator` with no flags,
    /// or `--profile default` / `--profile gaming` explicitly — both names
    /// work and select this exact same profile; there is no separate
    /// "Gaming" config to confuse this with).
    ///
    /// Tuned for a single-PC, mains-powered desktop gaming workload: audio
    /// and input (T0) get the tightest possible slice and starvation ceiling
    /// since that work is inherently short-lived and the desktop has CPU
    /// headroom to spare for it; the render/game-logic thread (T2) is bounded
    /// to <3 frame-times of starvation at 144Hz so background work (shader
    /// compilation, asset streaming, Discord, OBS, etc.) cannot visibly
    /// stutter the frame. Combined with full-clock DVFS on every tier (see
    /// tier_perf_target[] in imperator.bpf.c) and lock-holder protection
    /// (lock.bpf.c, see --lock-boost) for futex-heavy Wine/Proton threads,
    /// this profile requires no additional configuration on a desktop PC.
    #[value(alias = "gaming")]
    Default,
    /// Simulation / strategy game profile.
    ///
    /// Optimises for workloads with a dominant long-running simulation or
    /// open-world streaming thread (RTS, 4X, city-builder, open-world RPG)
    /// rather than many short-burst latency-critical threads.
    ///
    /// Changes vs the Default profile:
    ///   - Larger quantum (4ms) reduces context-switch overhead on sustained T2/T3
    ///   - Looser starvation budgets: T3's deadline budget is 200ms (matches
    ///     Legacy), so a queued T3 task sorts behind newer T2 arrivals for up to
    ///     120ms, since nothing latency-critical is competing for the core
    ///   - T0/T1 thresholds are unchanged — audio and input remain protected
    ///
    /// FPS workloads running under this profile will behave correctly but
    /// may experience slightly higher background-task latency (looser T3
    /// starvation) than Default. Use Default/Esports for competitive FPS.
    Sim,
}

impl Profile {
    fn values(&self) -> (u64, u64, u64) {
        match self {
            Profile::Esports => (1000, 4000, 50000),
            Profile::Default => (2000, 8000, 100000),
            // Sim: 4ms quantum (matches Legacy — reduces context-switch overhead
            // on sustained T2/T3 work), 8ms new-flow bonus (matches Default),
            // 200ms T3 starvation (matches Legacy — sim threads are long-running
            // by nature and nothing latency-critical competes with them).
            Profile::Sim => (4000, 8000, 200000),
        }
    }

    fn starvation_threshold(&self) -> [u64; 8] {
        match self {
            Profile::Esports => [
                1_500_000, 4_000_000, 20_000_000, 50_000_000,
                50_000_000, 50_000_000, 50_000_000, 50_000_000,
            ],
            // DESKTOP POLICY (default): scx_imperator targets desktop PCs only —
            // mains-powered, no thermal/battery constraint — so the Default
            // profile is tuned as a real desktop-gaming profile rather than a
            // generic middle ground between Esports and Legacy.
            //
            // T0 tightened 3ms -> 1.5ms (matches Esports): there is no reason to
            // tolerate slower worst-case input/audio latency on a desktop with
            // CPU headroom to spare — this is a free win with no throughput cost
            // since T0 work is inherently short-lived.
            //
            // T2 tightened 40ms -> 20ms (matches Esports): 40ms is ~5.7 frames at
            // 144Hz and ~3.3 frames at 240Hz — long enough for a starved render
            // thread to produce a visible stutter on a high-refresh desktop
            // monitor, which is the realistic target display for this profile.
            // 20ms bounds worst-case render-thread starvation to <3 frames at
            // 144Hz while remaining looser than Esports' T0/T1 (this profile
            // still favors smoother frame pacing over Esports' minimum-latency
            // input path).
            //
            // T1/T3 and quantum/new-flow-bonus are unchanged from the validated
            // baseline (see CAKE_DEFAULT_STARVATION_T3 in intf.h and the Arc
            // Raiders A/B note on enqueue-time kicks) — only T0/T2 needed
            // tightening to reflect desktop-gaming intent.
            Profile::Default => [
                1_500_000, 8_000_000, 20_000_000, 100_000_000,
                100_000_000, 100_000_000, 100_000_000, 100_000_000,
            ],
            // Sim: T0 loosened relative to Default (3ms vs Default's 1.5ms) —
            // these no longer match, despite the original gen7.5 comment claiming
            // "T0/T1 identical to Gaming" (the profile this comment refers to was
            // later renamed Default — see Profile enum). That claim predated the
            // desktop retune above; Default tightened T0 and Sim did not follow.
            // Left as-is deliberately rather than tightened to match: with the T0
            // multiplier fix below (256, giving a 1ms T0 slice at Sim's 4ms
            // quantum), 3ms starvation keeps the same 3x starvation:slice safety
            // margin as Default (1.5ms / 0.5ms slice = 3x) and Esports (6x) — i.e.
            // Sim's T0 is proportionally just as protected, scaled to its longer
            // base quantum, not literally identical in absolute terms. T1 still
            // matches Default exactly (8ms both). T2 loosened to 80ms (matches
            // Legacy — render threads in sim games have longer, more variable
            // frame times than in FPS titles), T3 at 200ms (matches Legacy — sim
            // thread is long-running by design, nothing latency-critical is
            // competing).
            Profile::Sim => [
                3_000_000, 8_000_000, 80_000_000, 200_000_000,
                200_000_000, 200_000_000, 200_000_000, 200_000_000,
            ],
        }
    }

    fn tier_multiplier(&self) -> [u32; 8] {
        match self {
            Profile::Esports => [256, 1024, 2048, 4095, 4095, 4095, 4095, 4095],
            // DESKTOP POLICY: T0 multiplier matches Esports (256, not 512).
            // At the 2ms Default-profile quantum, multiplier 512 gave T0 a ~1ms
            // slice — generous for "Critical" work (IRQ handlers, audio
            // callbacks, input) that is inherently short-lived and runs many
            // times per frame. 256 halves it to ~0.5ms, the same T0 slice as
            // Esports. This is a free responsiveness win: T0 tasks naturally
            // finish well under either slice, so the shorter cap only bites —
            // and only helps — on the rare pathological T0 task that overruns,
            // capping its worst-case hold time on the core sooner.
            Profile::Default => [256, 1024, 2048, 4095, 4095, 4095, 4095, 4095],
            // FIX (gen7.5-arithmetic): comment previously claimed Sim's 4ms quantum
            // at multiplier=512 gave a "~1ms slice, matching what Gaming used to
            // provide" (the profile referred to here was later renamed Default —
            // see Profile enum). That arithmetic was wrong: slice = quantum *
            // (mult/1024), so 4ms * (512/1024) = 2.0ms, not 1ms — double the old
            // Default profile's actual T0 slice (1ms) and quadruple the current
            // Default's (0.5ms). Sim's worst-case T0 hold time was never actually
            // equivalent to Default's; it silently grew further out of step the
            // moment Default tightened above.
            //
            // Tightened 512 -> 256 to restore the same ~1ms T0 slice this comment
            // always intended Sim to have (4ms * (256/1024) = 1ms — verified below).
            // Same free-win rationale as Default's T0 tightening above: T0 work
            // (audio/input) is short-lived regardless of profile, so capping its
            // worst-case hold time tighter only helps the rare pathological case
            // and costs nothing on the common path. This still leaves Sim's T0
            // slice 2x Default's (1ms vs 0.5ms) since Sim's base quantum is 2x
            // Default's (4ms vs 2ms) — that gap is real and intentional, not a
            // typo; Sim is the one profile where the base quantum itself is
            // deliberately longer (see Profile::values(), "reduces context-switch
            // overhead on sustained T2/T3 work"), so its T0 slice scales with it
            // by design. T1/T2 unchanged, T3 multiplier at 4095 (same as
            // Default/Esports max) — with a 4ms base quantum, T3 gets up to ~16ms
            // quanta, reducing context-switch fragmentation for sustained
            // simulation work.
            Profile::Sim => [256, 1024, 2048, 4095, 4095, 4095, 4095, 4095],
        }
    }

    // FIX (audit/F-03): wait_budget() removed. It computed distinct,
    // deliberately profile-tuned per-tier "wait budget" values (Esports:
    // 50µs/1ms/4ms; Default: 100µs/2ms/8ms; Sim: 100µs/2ms/16ms; T3 always
    // 0) that were packed into tier_configs and transmitted to BPF RODATA —
    // but UNPACK_BUDGET_NS was never called by any BPF code path, confirmed
    // by exhaustive grep across imperator_bpf.c and lock_bpf.c. No design
    // rationale for what the field was meant to drive existed anywhere in
    // the codebase (unlike sleep_entry_time or dsq_hint, both of which had
    // full mechanism writeups this audit could restore). Rather than guess
    // at unspecified scheduling behavior and add a new, unvalidated hot-path
    // mechanism to a codebase whose own history (see intf.h's tier_perf_target
    // / T2 DVFS note) already shows what happens when a tuning value ships
    // without this project's normal A/B validation, the field and its BPF-side
    // plumbing (CFG_SHIFT_BUDGET / CFG_MASK_BUDGET / UNPACK_BUDGET_NS /
    // CAKE_DEFAULT_WAIT_BUDGET_* in intf.h) have been removed. Starvation has
    // been repacked down to bit 28 to reclaim the freed range rather than
    // leave a hole in tier_configs — see intf.h's fused_config_t comment.

    fn tier_configs(&self, quantum_us: u64, starvation_override: Option<u64>) -> [u64; 8] {
        let base_starvation = self.starvation_threshold();
        let multiplier = self.tier_multiplier();

        let starvation: [u64; 8] = if let Some(cli_us) = starvation_override {
            let cli_ns = cli_us * 1000;
            let default_t3 = base_starvation[3];
            if default_t3 > 0 {
                base_starvation.map(|s| s * cli_ns / default_t3)
            } else {
                base_starvation
            }
        } else {
            base_starvation
        };

        let mut configs = [0u64; 8];
        for i in 0..8 {
            let quantum_kns = (quantum_us * 1000) >> 10;
            configs[i] = (multiplier[i] as u64 & 0xFFF)
                | ((quantum_kns & 0xFFFF) << 12)
                | (((starvation[i] >> 10) & 0xFFFFF) << 28);
        }
        configs
    }
}

/// How lock-holder detection is hooked into the kernel (see lock.bpf.c).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LockBoost {
    /// fexit probes if the kernel supports them, else syscall tracepoints.
    Auto,
    /// fexit probes on the in-kernel futex functions only.
    Fexit,
    /// syscalls:sys_{enter,exit}_futex* tracepoints only.
    Tracepoint,
    /// No lock-holder detection.
    Off,
}

/// In-kernel futex functions the fexit probes attach to (all required).
const FEXIT_FUTEX_TARGETS: [&str; 7] = [
    "__futex_wait",
    "futex_wait_multiple",
    "futex_wait_requeue_pi",
    "futex_lock_pi",
    "futex_wake",
    "futex_wake_op",
    "futex_unlock_pi",
];

/// Which lock-probe program sets were enabled for loading.
#[derive(Debug, Clone, Copy, Default)]
struct LockProbePlan {
    fexit: bool,
    tracepoint: bool,
}

/// True when every name is a function symbol in /proc/kallsyms (one pass).
fn all_in_kallsyms(names: &[&str]) -> bool {
    use std::io::BufRead;
    let Ok(f) = std::fs::File::open("/proc/kallsyms") else {
        return false;
    };
    let mut found = vec![false; names.len()];
    for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
        if let Some(sym) = line.split_whitespace().nth(2) {
            if let Some(i) = names.iter().position(|n| *n == sym) {
                found[i] = true;
            }
        }
    }
    found.iter().all(|&f| f)
}

/// The syscall tracepoint directory, whichever tracefs mount exposes it.
fn syscall_events_dir() -> Option<std::path::PathBuf> {
    ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .map(|base| std::path::Path::new(base).join("events/syscalls"))
        .find(|p| p.is_dir())
}

/// Enable (autoload) the lock-probe programs `mode` asks for and the kernel
/// can take. Both sets may be loaded under `auto` so that run() can fall back
/// to tracepoints if attaching the fexit probes fails. Called before load:
/// a program whose target is missing would fail the whole skeleton load.
fn enable_lock_probes(open_skel: &mut OpenBpfSkel, mode: LockBoost) -> LockProbePlan {
    let mut plan = LockProbePlan::default();

    if matches!(mode, LockBoost::Auto | LockBoost::Fexit) {
        let in_btf = FEXIT_FUTEX_TARGETS
            .iter()
            .all(|f| scx_utils::compat::ksym_exists(f).unwrap_or(false));
        if in_btf && all_in_kallsyms(&FEXIT_FUTEX_TARGETS) {
            let p = &mut open_skel.progs;
            p.imperator_fexit_futex_wait.set_autoload(true);
            p.imperator_fexit_futex_wait_multiple.set_autoload(true);
            p.imperator_fexit_futex_wait_requeue_pi.set_autoload(true);
            p.imperator_fexit_futex_lock_pi.set_autoload(true);
            p.imperator_fexit_futex_wake.set_autoload(true);
            p.imperator_fexit_futex_wake_op.set_autoload(true);
            p.imperator_fexit_futex_unlock_pi.set_autoload(true);
            plan.fexit = true;
        } else {
            info!("Lock boost: futex functions not traceable on this kernel (missing BTF or symbols)");
        }
    }

    if matches!(mode, LockBoost::Auto | LockBoost::Tracepoint) {
        match syscall_events_dir() {
            Some(dir) if dir.join("sys_enter_futex").is_dir() && dir.join("sys_exit_futex").is_dir() => {
                let p = &mut open_skel.progs;
                p.imperator_tp_enter_futex.set_autoload(true);
                p.imperator_tp_exit_futex.set_autoload(true);
                // futex2 syscalls (futex_waitv 5.16+, futex_wait/futex_wake 6.7+).
                p.imperator_tp_exit_futex_waitv
                    .set_autoload(dir.join("sys_exit_futex_waitv").is_dir());
                p.imperator_tp_exit_futex_wait
                    .set_autoload(dir.join("sys_exit_futex_wait").is_dir());
                p.imperator_tp_exit_futex_wake
                    .set_autoload(dir.join("sys_exit_futex_wake").is_dir());
                plan.tracepoint = true;
            }
            _ => info!("Lock boost: futex syscall tracepoints not found (is tracefs mounted?)"),
        }
    }

    plan
}

/// 🍰 scx_imperator: A sched_ext scheduler applying CAKE bufferbloat concepts
///
/// DESKTOP PCs ONLY. `sudo scx_imperator` with no flags runs the desktop
/// Default profile (a.k.a. `--profile gaming`, an accepted alias for the
/// same profile) — no laptop battery, thermal, or server power-saving logic
/// exists in this scheduler to configure or disable.
///
/// 4-TIER SYSTEM (classified by avg_runtime):
///   T0 Critical  (<100µs): IRQ, input, audio, network
///   T1 Interact  (<2ms):   compositor, physics, AI
///   T2 Frame     (<8ms):   game render, encoding
///   T3 Bulk      (≥8ms):   compilation, background
#[derive(Parser, Debug)]
#[command(author, version, about = "🍰 scx_imperator scheduler", verbatim_doc_comment)]
struct Args {
    /// Scheduling profile. Default requires no other flags and is tuned for
    /// a single mains-powered desktop gaming PC. `--profile gaming` is an
    /// accepted alias for the same profile.
    #[arg(long, short, value_enum, default_value_t = Profile::Default)]
    profile: Profile,
    #[arg(long)]
    quantum: Option<u64>,
    #[arg(long)]
    new_flow_bonus: Option<u64>,
    #[arg(long)]
    starvation: Option<u64>,
    /// Launch the interactive TUI dashboard. Also enables scheduler
    /// telemetry collection (BPF-side `enable_stats`) for the duration of
    /// the session — see --stats if you want telemetry without the TUI.
    #[arg(long, short)]
    verbose: bool,
    /// FIX (audit/F-04): enable scheduler telemetry (BPF-side `enable_stats`
    /// — tier dispatch counts, tick preemptions, preemption kicks,
    /// dispatch-latency EWMA, etc.) without launching the interactive
    /// TUI. For headless/systemd deployments: with this flag, a summary is
    /// logged periodically (see Scheduler::log_stats_summary) and the raw
    /// per-CPU counters remain readable via `bpftool map dump` on the
    /// `bss` map — neither is possible without it, since --verbose was
    /// previously the *only* way to turn telemetry on at all. Redundant
    /// (harmless) when combined with --verbose, which already implies it.
    #[arg(long, short = 's')]
    stats: bool,
    /// TUI dashboard refresh interval, in seconds. Only affects --verbose
    /// mode; headless stats logging (--stats without --verbose) uses its
    /// own fixed ~60s cadence, piggybacked on the event loop's existing
    /// signal-wait timeout rather than a separate configurable timer.
    #[arg(long, default_value_t = 1)]
    interval: u64,
    /// Use the exhaustive O(nr_cpus^2) ETD calibration sweep — every CPU
    /// pair — instead of the default representative sample (a handful of
    /// evenly-spread CPU pairs per LLC pair; see select_etd_pairs() in this
    /// file). The exhaustive sweep leaves no sampling gaps in the latency
    /// matrix, at the cost of a longer calibration window: every measured
    /// pair briefly holds two CPUs under SCHED_FIFO priority 99 (see
    /// calibrate.rs's module doc comment for why that's worth minimizing by
    /// default), and pair count scales O(n^2) with core count rather than
    /// O(LLC pairs). Meant for offline analysis, or checking whether
    /// representative sampling is missing something on a specific system's
    /// topology — not for routine use. No effect on systems with 0 or 1
    /// populated LLCs: calibration is always skipped entirely there
    /// regardless of this flag, since try_write_etd_costs() never reads any
    /// entry either sweep would produce in that case.
    #[arg(long)]
    full_etd_sweep: bool,
    /// Lock-holder protection: a task that just acquired a futex-based lock
    /// is not chosen as a preemption victim and may run briefly past its
    /// slice, and if it is preempted while holding the lock it is re-queued
    /// slightly ahead of its tier (see lock.bpf.c). `auto` uses fexit probes
    /// when the kernel allows and falls back to syscall tracepoints; `off`
    /// disables detection entirely (useful for A/B comparisons).
    #[arg(long, value_enum, default_value_t = LockBoost::Auto)]
    lock_boost: LockBoost,
    /// Disable the IRQ-wake boost (a wakeup issued from hardirq/softirq
    /// context, including every timer expiry, sorts as T0 — T2 for bulk
    /// tasks — for that dispatch). For A/B comparisons.
    #[arg(long)]
    no_irq_boost: bool,
}

impl Args {
    fn effective_values(&self) -> (u64, u64, u64) {
        let (q, nfb, starv) = self.profile.values();
        (
            self.quantum.unwrap_or(q),
            self.new_flow_bonus.unwrap_or(nfb),
            self.starvation.unwrap_or(starv),
        )
    }
}

struct Scheduler<'a> {
    skel: BpfSkel<'a>,
    args: Args,
    topology: topology::TopologyInfo,
    latency_matrix: Arc<Mutex<Vec<Vec<f64>>>>,
    /// eventfd read end: fires once when ETD calibration completes.
    /// -1 if creation failed (non-fatal: falls back to 60 s timeout polling).
    etd_efd: i32,
    /// Lock-probe program sets loaded with the skeleton (attached in run()).
    lock_plan: LockProbePlan,
}

impl Drop for Scheduler<'_> {
    fn drop(&mut self) {
        if self.etd_efd >= 0 {
            unsafe { libc::close(self.etd_efd) };
        }
    }
}

/// FIX (Weakness-4 / etd-sampling): choose a small, representative set of
/// cross-LLC CPU pairs for ETD calibration instead of measuring every CPU
/// pair in the system.
///
/// try_write_etd_costs() (below) only ever reads cross-LLC matrix entries —
/// same-LLC entries are explicitly skipped there — and reduces every LLC
/// pair down to one u8 via the minimum across whatever entries got measured
/// for it. Measuring same-LLC pairs is therefore pure waste, provably never
/// consumed, and inter-core latency across an LLC pair is governed by which
/// two physical domains (CCDs/CCXs/sockets) the two CPUs sit in, not by
/// which specific core within each domain — so a handful of well-spread
/// samples per LLC pair characterizes it about as well as an exhaustive
/// sweep would, at a fraction of the cost.
///
/// That cost is the actual point: every measured pair spends its full
/// warmup+measurement window with two CPUs pinned under SCHED_FIFO priority
/// 99, unavailable to any non-RT task — including a game thread that
/// happens to land on one of them — for that window. The number of pairs
/// this function returns is what bounds how long that exposure lasts in
/// total and how many distinct CPUs it ever touches.
///
/// Returns an empty Vec when there's nothing worth measuring: fewer than two
/// populated LLCs (single-CCD/single-CCX desktops — the common case,
/// including every part with a single monolithic die) means every matrix
/// entry try_write_etd_costs() would ever read stays at its default
/// "uncalibrated" value no matter what calibration measures. The caller
/// skips spawning the calibration thread entirely in that case, removing
/// the RT-priority exposure altogether rather than just shrinking it.
///
/// This function isn't the only way to get a latency matrix: `--full-etd-sweep`
/// bypasses it entirely in favor of calibrate_full_matrix()'s exhaustive
/// C(nr_cpus, 2) sweep, for anyone who wants that trade-off instead.
fn select_etd_pairs(topo: &topology::TopologyInfo) -> Vec<(usize, usize)> {
    // Samples per LLC pair. 3 mirrors the min-of-several robustness the old
    // exhaustive sweep got "for free" from having dozens of candidate pairs
    // per LLC pair to take a minimum over, without needing anywhere near
    // that many measurements to get it.
    const SAMPLES_PER_LLC_PAIR: usize = 3;

    let llc_members: Vec<Vec<usize>> = topo
        .llc_cpu_mask
        .iter()
        .filter(|&&mask| mask != 0)
        .map(|&mask| {
            (0..topology::MAX_CPUS)
                .filter(|&cpu| mask & (1u64 << cpu) != 0)
                .collect()
        })
        .collect();

    if llc_members.len() <= 1 {
        return Vec::new();
    }

    // Spread `k` sample indices evenly across a list of length `len` —
    // spread_indices(8, 3) == [0, 3, 7], not [0, 1, 2] — so samples don't
    // all land on adjacent/SMT-sibling CPUs, which would share local noise
    // characteristics rather than adding independent data points.
    fn spread_indices(len: usize, k: usize) -> Vec<usize> {
        if len == 0 || k == 0 {
            return Vec::new();
        }
        let k = k.min(len);
        if k == 1 {
            return vec![0];
        }
        (0..k).map(|i| i * (len - 1) / (k - 1)).collect()
    }

    let mut pairs = Vec::new();
    for a in 0..llc_members.len() {
        for b in (a + 1)..llc_members.len() {
            let cpus_a = &llc_members[a];
            let cpus_b = &llc_members[b];
            let k = SAMPLES_PER_LLC_PAIR.min(cpus_a.len()).min(cpus_b.len());
            let idx_a = spread_indices(cpus_a.len(), k);
            let idx_b = spread_indices(cpus_b.len(), k);
            for i in 0..k {
                pairs.push((cpus_a[idx_a[i]], cpus_b[idx_b[i]]));
            }
        }
    }
    pairs
}

impl<'a> Scheduler<'a> {
    fn new(
        args: Args,
        open_object: &'a mut std::mem::MaybeUninit<libbpf_rs::OpenObject>,
    ) -> Result<Self> {
        use libbpf_rs::skel::{OpenSkel, SkelBuilder};

        let skel_builder = BpfSkelBuilder::default();
        let mut open_skel = skel_builder
            .open(open_object)
            .context("Failed to open BPF skeleton")?;

        scx_utils::import_enums!(open_skel);

        let topo = topology::detect()?;
        let (quantum, new_flow_bonus, _) = args.effective_values();

        let etd_pairs = select_etd_pairs(&topo);

        // ── eventfd for ETD completion notification ───────────────────────
        // The background thread writes to this fd when calibration finishes.
        // The event loop polls [signalfd, etd_efd] and shrinks to [signalfd]
        // after the eventfd fires — matching s6's dynamic poll-set pattern.
        //
        // EFD_NONBLOCK: read() returns EAGAIN instead of blocking when empty.
        // EFD_CLOEXEC:  not inherited across exec.
        //
        // FIX (Weakness-4): skipped entirely when etd_pairs is empty (fewer
        // than 2 populated LLCs — see select_etd_pairs()). There's nothing
        // for the eventfd to signal completion of, and the rest of this
        // codebase already treats etd_efd < 0 as "no eventfd available, fall
        // back to 60s timeout polling" (see the run() loop) — reusing that
        // exact path here means "calibration wasn't needed" doesn't need a
        // new code path of its own, and try_write_etd_costs() already
        // no-ops harmlessly forever against the all-zero matrix that results.
        let etd_efd = if etd_pairs.is_empty() {
            info!("ETD: single populated LLC detected — skipping calibration, nothing to steal across");
            -1i32
        } else {
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if fd < 0 {
                warn!(
                    "Failed to create ETD eventfd ({}), falling back to 60s timeout polling",
                    std::io::Error::last_os_error()
                );
            }
            fd
        };

        // Duplicate the fd for the background thread (write end).
        // Scheduler owns etd_efd (read, closed in Drop).
        // Thread owns etd_efd_write (write, closed by thread after signalling).
        let etd_efd_write = if etd_efd >= 0 {
            let fd = unsafe { libc::dup(etd_efd) };
            if fd < 0 {
                warn!("dup(etd_efd) failed — falling back to timeout polling");
                -1i32
            } else {
                fd
            }
        } else {
            -1i32
        };

        let nr_cpus_cal = topo.nr_cpus;
        let latency_matrix = Arc::new(Mutex::new(vec![vec![0.0f64; nr_cpus_cal]; nr_cpus_cal]));

        if !etd_pairs.is_empty() {
            let full_sweep = args.full_etd_sweep;
            let full_pair_count = (nr_cpus_cal * nr_cpus_cal.saturating_sub(1)) / 2;

            if full_sweep {
                info!(
                    "Starting ETD calibration in background (--full-etd-sweep: exhaustive {} pairs, \
                     not the default {} representative pairs)...",
                    full_pair_count,
                    etd_pairs.len()
                );
                // FIX (Medium-1 / full-etd-sweep-warning): --full-etd-sweep re-opts
                // into the full O(n^2) RT-priority exposure that select_etd_pairs()'s
                // default representative sampling exists specifically to avoid (see
                // that function's doc comment). Each measured pair briefly holds two
                // CPUs under SCHED_FIFO priority 99 — real-time, strictly above every
                // sched_ext/CFS task including an already-running game — for its full
                // warmup+measurement window. The default path keeps that exposure to
                // a handful of pairs; this flag removes the ceiling entirely and
                // scales it back up with core count. Warned here, at the moment it
                // happens, rather than left to a doc comment someone may not have
                // read before passing the flag on a scheduler restart mid-session.
                warn!(
                    "--full-etd-sweep: measuring {}x as many pairs as the default ({} vs {}). Each \
                     pair briefly holds two CPUs under real-time priority (SCHED_FIFO 99), which can \
                     preempt an already-running game on whichever CPUs are being measured at that \
                     moment. Fine at boot before launching anything latency-sensitive; avoid pairing \
                     this flag with a scheduler restart while a game is already running.",
                    full_pair_count / etd_pairs.len().max(1),
                    full_pair_count,
                    etd_pairs.len()
                );
            } else {
                info!(
                    "Starting ETD calibration in background ({} representative pairs, not the full {}-pair \
                     sweep — pass --full-etd-sweep for that)...",
                    etd_pairs.len(),
                    full_pair_count
                );
            }
            let matrix_bg = latency_matrix.clone();
            let is_verbose = args.verbose;

            std::thread::spawn(move || {
                // FIX (quality-focus / calibrate_full_matrix): --full-etd-sweep is
                // what makes calibrate_full_matrix a real, reachable feature rather
                // than dead code wearing an #[allow]. Same measure_pair() underneath
                // either way — only the pair list differs, exactly as designed when
                // calibrate_pairs() was factored out of it. Each branch gets its own
                // progress-callback closure literal (rather than one shared `let`
                // binding passed to both) to match the exact capture pattern the
                // single-branch version already had before this flag existed —
                // known to compile, not merely reasoned to.
                let result = if full_sweep {
                    calibrate::calibrate_full_matrix(
                        nr_cpus_cal,
                        &calibrate::EtdConfig::default(),
                        |current, total, is_complete| {
                            if !is_verbose {
                                tui::render_calibration_progress(current, total, is_complete);
                            }
                        },
                    )
                } else {
                    calibrate::calibrate_pairs(
                        nr_cpus_cal,
                        &etd_pairs,
                        &calibrate::EtdConfig::default(),
                        |current, total, is_complete| {
                            if !is_verbose {
                                tui::render_calibration_progress(current, total, is_complete);
                            }
                        },
                    )
                };
                match matrix_bg.lock() {
                    Ok(mut m)  => *m = result,
                    Err(e)     => *e.into_inner() = result,
                }
                // Signal ETD completion.  The event loop wakes within microseconds
                // and writes the LLC cost table — not up to 1 second later.
                if etd_efd_write >= 0 {
                    let val: u64 = 1;
                    unsafe {
                        libc::write(
                            etd_efd_write,
                            &val as *const u64 as *const libc::c_void,
                            8,
                        );
                        libc::close(etd_efd_write);
                    }
                }
            });
        }

        // Configure BPF rodata
        if let Some(rodata) = &mut open_skel.maps.rodata_data {
            rodata.quantum_ns       = quantum * 1000;
            rodata.new_flow_bonus_ns = new_flow_bonus * 1000;
            // FIX (audit/F-04): was `args.verbose` only, meaning the standard
            // headless/systemd deployment (no -v) collected zero telemetry —
            // every field in imperator_stats stayed at 0 for the life of the
            // session, silently, with no way to tell that from a stats dump.
            // --stats now enables the identical BPF-side collection
            // independently of the TUI; see Args::stats and
            // Scheduler::log_stats_summary for the headless-visibility half
            // of this fix.
            rodata.enable_stats     = args.verbose || args.stats;
            rodata.irq_boost        = !args.no_irq_boost;
            rodata.tier_configs     = args.profile.tier_configs(quantum, args.starvation);
            rodata.has_hybrid       = topo.has_hybrid_cores;

            // Gap-4 / Suggestion 1: Wire big_cpu_mask to BPF RODATA.
            // topology.rs computes this as a u64 bitmask of P-core / big-core
            // CPU IDs during sched_ext attachment.  Previously this field was
            // computed but never written to BPF — imperator knew hybrid cores
            // existed (has_hybrid) but had no placement information about which
            // specific CPUs were P-cores.  Writing it here completes the wiring
            // that enables imperator_select_cpu's idle-path P-core preference.
            // On non-hybrid systems: big_cpu_mask stays 0 (default), and the
            // has_hybrid=false RODATA gate in BPF ensures the mask is never read.
            rodata.big_cpu_mask     = topo.big_cpu_mask;

            // Wire the five previously-dead topology fields to BPF RODATA.
            // These were computed correctly in topology.rs and received correctness
            // fixes this session but were never forwarded to BPF until now.
            //
            // cpu_core_id: physical core ID per logical CPU — bridge from CPU
            //   index to core_cpu_mask / core_thread_mask lookups in BPF.
            // cpu_thread_bit: SMT thread slot bitmask per logical CPU — used in
            //   core occupancy checks for fully-idle core detection.
            // core_cpu_mask: 64-bit bitmask of all logical CPUs per physical
            //   core — enables SMT-aware hybrid placement steering.
            // core_thread_mask: bitmask of all SMT slots per physical core —
            //   denominator for fully-idle core detection.
            // threads_per_ccd: logical CPU count of largest CCD. No longer read
            //   by the BPF side since the steal depth gate it fed was removed
            //   (audit/G5-6); the rodata variable remains, so it is still set.
            for (i, &v) in topo.cpu_core_id.iter().enumerate().take(64) {
                rodata.cpu_core_id[i] = v as u32;
            }
            for (i, &v) in topo.cpu_thread_bit.iter().enumerate().take(64) {
                rodata.cpu_thread_bit[i] = v as u32;
            }
            for (i, &v) in topo.core_cpu_mask.iter().enumerate().take(64) {
                rodata.core_cpu_mask[i] = v;
            }
            for (i, &v) in topo.core_thread_mask.iter().enumerate().take(64) {
                rodata.core_thread_mask[i] = v as u32;
            }
            rodata.threads_per_ccd  = topo.threads_per_ccd;

            let llc_count = topo.llc_cpu_mask.iter().filter(|&&m| m != 0).count() as u32;
            rodata.nr_llcs = llc_count.max(1);
            rodata.nr_cpus = topo.nr_cpus.min(64) as u32;
            for (i, &llc_id) in topo.cpu_llc_id.iter().enumerate() {
                rodata.cpu_llc_id[i] = llc_id as u32;
            }
            // NOTE: llc_cpu_mask is NOT written from Rust.
            // imperator_init (BPF side) computes it from cpu_llc_id at scheduler
            // attachment time — before any task is scheduled.  This eliminates
            // the partial-deploy hazard where a missing write left the mask
            // all-zeros, causing silent kick failures.
        }

        let lock_plan = enable_lock_probes(&mut open_skel, args.lock_boost);

        let skel = open_skel.load().context("Failed to load BPF program")?;

        Ok(Self { skel, args, topology: topo, latency_matrix, etd_efd, lock_plan })
    }

    fn run(&mut self, shutdown: Arc<AtomicBool>) -> Result<()> {
        // Block before attaching: the splash below runs for seconds, and a stop
        // request arriving meanwhile must stay pending for the signalfd.
        let mut mask = SigSet::empty();
        mask.add(Signal::SIGINT);
        mask.add(Signal::SIGTERM);
        if !self.args.verbose {
            mask.thread_block().context("Failed to block signals")?;
        }

        let _link = self
            .skel
            .maps
            .imperator_ops
            .attach_struct_ops()
            .context("Failed to attach scheduler")?;

        // Attached after the scheduler itself so the probes never run against
        // a half-initialised scheduler; dropped (detached) when run() returns.
        let _lock_links = self.attach_lock_probes();

        self.show_startup_splash()?;

        // FIX (audit/F-04): make telemetry status explicit rather than silent.
        if self.args.verbose || self.args.stats {
            info!(
                "Scheduler telemetry enabled (tier dispatches, tick preemptions, \
                 preemption kicks, dispatch-latency EWMA)"
            );
        }

        let mut etd_written = self.try_write_etd_costs();

        if self.args.verbose {
            tui::run_tui(
                &mut self.skel,
                shutdown.clone(),
                self.args.interval,
                self.topology.clone(),
            )?;
        } else {
            let sfd = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK)
                .context("Failed to create signalfd")?;

            use nix::poll::{poll, PollFd, PollFlags};
            use std::os::fd::BorrowedFd;

            // Build a fixed-size poll array.  fds[0] = signalfd (always polled).
            // fds[1] = etd_efd when available, else signalfd again as a dummy
            // (safe: n_fds == 1 when etd_efd < 0, so fds[1] is never passed to poll).
            //
            // Constructing both entries from raw fds avoids moving signal_pfd
            // into the else-arm before using it in the array (PollFd is not Copy).
            let active_etd_fd = if self.etd_efd >= 0 { self.etd_efd } else { sfd.as_raw_fd() };
            let mut fds = unsafe {
                [
                    PollFd::new(BorrowedFd::borrow_raw(sfd.as_raw_fd()), PollFlags::POLLIN),
                    PollFd::new(BorrowedFd::borrow_raw(active_etd_fd),   PollFlags::POLLIN),
                ]
            };

            // Gen 6: poll with a 1 s timeout so a BPF-side exit (watchdog,
            // runtime error) is reported within a second rather than up to a
            // minute later; the stats summary and ETD retry keep their ~60 s
            // cadence.
            let mut last_periodic = std::time::Instant::now();

            loop {
                // Dynamic fd count: mirrors s6's `iopause_g(x, 2 + (notifyfd >= 0))`.
                // After ETD fires (etd_written=true) or if the fd is unavailable,
                // shrink to 1 — steady state polls only the signalfd.
                let n_fds: usize = if etd_written || self.etd_efd < 0 { 1 } else { 2 };

                let result = poll(&mut fds[..n_fds], nix::poll::PollTimeout::from(1_000u16));

                match result {
                    Ok(n) if n > 0 => {
                        // Check etd eventfd first (non-blocking — EAGAIN if signalfd-only event).
                        if !etd_written && self.etd_efd >= 0 {
                            let mut val = 0u64;
                            let r = unsafe {
                                libc::read(
                                    self.etd_efd,
                                    &mut val as *mut u64 as *mut libc::c_void,
                                    8,
                                )
                            };
                            if r == 8 {
                                etd_written = self.try_write_etd_costs();
                                if !etd_written {
                                    warn!("ETD eventfd fired but matrix still empty — will retry at next timeout");
                                }
                            }
                        }

                        // Check signalfd.
                        match sfd.read_signal() {
                            Ok(Some(siginfo)) => {
                                // Exhaustive match — unexpected signals are programming errors.
                                match siginfo.ssi_signo as i32 {
                                    libc::SIGINT | libc::SIGTERM => {
                                        info!("Received signal {} — shutting down", siginfo.ssi_signo);
                                        shutdown.store(true, Ordering::Relaxed);
                                    }
                                    other => {
                                        warn!("Unexpected signal {} on signalfd — this is a bug", other);
                                    }
                                }
                                break;
                            }
                            Ok(None) | Err(nix::errno::Errno::EAGAIN) => {
                                // signalfd not ready — only ETD fd fired; continue.
                            }
                            Err(e) => {
                                warn!("read_signal error: {}", e);
                                break;
                            }
                        }
                    }
                    Ok(_) => {
                        // Every ~60 s: retry the ETD write (covers the
                        // eventfd-unavailable path) and, with --stats, log a
                        // telemetry summary (FIX audit/F-04).
                        if last_periodic.elapsed() >= std::time::Duration::from_secs(60) {
                            last_periodic = std::time::Instant::now();
                            if !etd_written {
                                etd_written = self.try_write_etd_costs();
                            }
                            if self.args.stats {
                                self.log_stats_summary();
                            }
                        }
                        if scx_utils::uei_exited!(&self.skel, uei) {
                            match scx_utils::uei_report!(&self.skel, uei) {
                                Ok(reason) => warn!("BPF scheduler exited: {:?}", reason),
                                Err(e)     => warn!("BPF scheduler exited (reason unavailable: {})", e),
                            }
                            break;
                        }
                    }
                    Err(nix::errno::Errno::EINTR) => {
                        if shutdown.load(Ordering::Relaxed) { break; }
                    }
                    Err(e) => {
                        warn!("poll() error: {}", e);
                        break;
                    }
                }
            }
        }

        info!("scx_imperator scheduler shutting down");
        Ok(())
    }

    /// Attach the lock-probe programs enabled by enable_lock_probes():
    /// fexit first, syscall tracepoints if that fails. All-or-nothing per set,
    /// so a task is never flagged by a probe whose release probe is missing.
    fn attach_lock_probes(&self) -> Vec<libbpf_rs::Link> {
        let progs = &self.skel.progs;

        if self.lock_plan.fexit {
            let fexit = [
                &progs.imperator_fexit_futex_wait,
                &progs.imperator_fexit_futex_wait_multiple,
                &progs.imperator_fexit_futex_wait_requeue_pi,
                &progs.imperator_fexit_futex_lock_pi,
                &progs.imperator_fexit_futex_wake,
                &progs.imperator_fexit_futex_wake_op,
                &progs.imperator_fexit_futex_unlock_pi,
            ];
            match fexit.iter().map(|p| p.attach()).collect::<Result<Vec<_>, _>>() {
                Ok(links) => {
                    info!("Lock boost: futex fexit probes attached");
                    return links;
                }
                Err(e) => warn!("Lock boost: attaching fexit probes failed ({e})"),
            }
        }

        if self.lock_plan.tracepoint {
            let tps = [
                &progs.imperator_tp_enter_futex,
                &progs.imperator_tp_exit_futex,
                &progs.imperator_tp_exit_futex_wait,
                &progs.imperator_tp_exit_futex_waitv,
                &progs.imperator_tp_exit_futex_wake,
            ];
            match tps
                .iter()
                .filter(|p| p.autoload())
                .map(|p| p.attach())
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(links) => {
                    info!("Lock boost: futex syscall tracepoints attached ({} programs)", links.len());
                    return links;
                }
                Err(e) => warn!("Lock boost: attaching futex tracepoints failed ({e})"),
            }
        }

        if self.args.lock_boost != LockBoost::Off {
            warn!("Lock boost: no probe set could be attached; lock-holder protection is off");
        }
        Vec::new()
    }

    /// Compress the ETD matrix into per-LLC-pair costs and write to BPF BSS.
    ///
    /// Returns true when data was written, false when calibration is still
    /// in progress (matrix all-zeros) or the mutex is contested.
    ///
    /// Uses try_lock() so a contested mutex causes a fast retry at the next
    /// wakeup rather than blocking the event loop.  With the eventfd mechanism,
    /// the thread releases the mutex before firing the fd, so contention in
    /// practice is impossible — try_lock() is defense-in-depth.
    fn try_write_etd_costs(&mut self) -> bool {
        let matrix = match self.latency_matrix.try_lock() {
            Ok(m)  => m.clone(),
            Err(_) => return false,
        };

        if !matrix.iter().flatten().any(|&v| v > 0.0) {
            return false;
        }

        let nr_cpus = matrix.len().min(topology::MAX_CPUS);
        let nr_llcs = self
            .topology
            .llc_cpu_mask
            .iter()
            .filter(|&&m| m != 0)
            .count()
            .min(topology::MAX_LLCS);

        let matrix_ref = &matrix;

        if let Some(bss) = &mut self.skel.maps.bss_data {
            for llc_a in 0..nr_llcs {
                for llc_b in 0..nr_llcs {
                    if llc_a == llc_b { continue; }
                    let min_ns = (0..nr_cpus)
                        .filter(|&ca| self.topology.cpu_llc_id[ca] as usize == llc_a)
                        .flat_map(|ca| {
                            (0..nr_cpus)
                                .filter(|&cb| self.topology.cpu_llc_id[cb] as usize == llc_b)
                                .filter_map(move |cb| {
                                    let v = matrix_ref[ca][cb];
                                    if v > 0.0 { Some(v) } else { None }
                                })
                        })
                        .fold(f64::MAX, f64::min);

                    let cost: u8 = if min_ns == f64::MAX {
                        0
                    } else {
                        // FIX (Bug-3): floor at 1 so a legitimately measured but
                        // sub-4ns result (physically impossible for cross-LLC but
                        // not rejected by the type system) is never written as 0.
                        // The BPF side uses `cost == 0` as "uncalibrated" sentinel;
                        // a 0 written here would cause that LLC pair to be skipped
                        // in ETD steal ordering, falling back to index order as if
                        // calibration had never run.  .max(1) is consistent with
                        // calibrate.rs's own 500ns sentinel for affinity failures.
                        ((min_ns / 4.0) as u64).min(255).max(1) as u8
                    };
                    bss.llc_etd_cost[llc_a][llc_b] = cost;
                }
            }
            info!("ETD: LLC cost table written ({} LLCs)", nr_llcs);
        }
        true
    }

    /// FIX (audit/F-04): periodic headless telemetry summary.
    ///
    /// BPF stats collection (`enable_stats`) used to be wired 1:1 to
    /// `--verbose`, which also launches the interactive TUI — there was no
    /// way to collect scheduler telemetry without a TTY and a live
    /// dashboard attached. The common deployment (a background daemon under
    /// systemd, no `-v`) therefore got zero observability: every field in
    /// `imperator_stats` stayed at 0 for the life of the session, and any
    /// external tool reading the BPF map directly saw permanent, silent
    /// zeros with no signal that stats were disabled at all.
    ///
    /// `--stats` now enables the identical BPF-side collection independently
    /// of `--verbose` (see `rodata.enable_stats` in `Scheduler::new`), and
    /// this method — called from the headless event loop's existing 60s
    /// timeout branch, so no separate timer is introduced — logs a summary
    /// via the standard `log` crate. That gives systemd/journald visibility
    /// without requiring `bpftool`, while `bpftool map dump` on the `bss`
    /// map remains available for anyone who wants the raw per-CPU counters
    /// this summary is aggregated from.
    ///
    /// Reuses `tui::aggregate_stats` — the exact same aggregation the
    /// interactive dashboard uses — so headless and TUI numbers are always
    /// computed identically and can never drift apart into two competing
    /// implementations of the same sum.
    ///
    /// Cadence is the ~60s poll timeout already in the event loop, not
    /// `--interval` (which stays TUI-refresh-only, see Args::interval) —
    /// a background daemon's log wants an infrequent heartbeat, not a
    /// dashboard's once-a-second refresh rate.
    fn log_stats_summary(&self) {
        let stats = tui::aggregate_stats(&self.skel);

        let mean_jitter = if stats.nr_jitter_ewma_count == 0 {
            "n/a (no DSQ-path samples yet)".to_string()
        } else {
            format!(
                "{:.1}µs ({} samples)",
                stats.nr_jitter_ewma_sum as f64 / stats.nr_jitter_ewma_count as f64,
                stats.nr_jitter_ewma_count
            )
        };

        info!(
            "scheduler stats: dispatches[wakeup={} requeue={}] tier_dispatches={:?} \
             tick_preempts={:?} preempt_kicks={} prev_kept={} \
             lock_holder_protects={} irq_wake_boosts={} waker_tier_boosts={} \
             cadence_caps={} mean_dispatch_latency={}",
            stats.nr_new_flow_dispatches,
            stats.nr_old_flow_dispatches,
            stats.nr_tier_dispatches,
            stats.nr_tick_preempts_tier,
            stats.nr_preempt_kicks,
            stats.nr_prev_kept,
            stats.nr_lock_holder_protects,
            stats.nr_irq_wake_boosts,
            stats.nr_waker_tier_boosts,
            stats.nr_cadence_caps,
            mean_jitter,
        );
    }

    fn show_startup_splash(&self) -> Result<()> {
        let (q, _nfb, starv) = self.args.effective_values();
        let profile_str = format!("{:?}", self.args.profile).to_uppercase();
        let matrix = self
            .latency_matrix
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        tui::render_startup_screen(tui::StartupParams {
            topology: &self.topology,
            latency_matrix: &matrix,
            profile: &profile_str,
            quantum: q,
            starvation: starv,
        })
    }
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    let shutdown = Arc::new(AtomicBool::new(false));
    let mut open_object = std::mem::MaybeUninit::uninit();
    let mut scheduler = Scheduler::new(args, &mut open_object)?;
    scheduler.run(shutdown)?;
    Ok(())
}

#[cfg(test)]
mod etd_pair_selection_tests {
    use super::*;

    // Pure logic, no hardware pinning/measurement involved — unlike
    // calibrate.rs's test_measure_pair_smoke, these are fully deterministic.
    fn zeroed_topo() -> topology::TopologyInfo {
        topology::TopologyInfo {
            nr_cpus: 0,
            has_dual_ccd: false,
            has_hybrid_cores: false,
            smt_enabled: false,
            cpu_sibling_map: [0; topology::MAX_CPUS],
            cpu_llc_id: [0; topology::MAX_CPUS],
            cpu_is_big: [0; topology::MAX_CPUS],
            cpu_core_id: [0; topology::MAX_CPUS],
            cpu_thread_bit: [0; topology::MAX_CPUS],
            core_cpu_mask: [0; topology::MAX_CPUS],
            core_thread_mask: [0; topology::MAX_CPUS],
            llc_cpu_mask: [0; topology::MAX_LLCS],
            big_cpu_mask: 0,
            threads_per_ccd: 0,
        }
    }

    #[test]
    fn no_llcs_populated_returns_no_pairs() {
        let topo = zeroed_topo();
        assert!(select_etd_pairs(&topo).is_empty());
    }

    #[test]
    fn single_llc_returns_no_pairs() {
        // Single-CCD/single-CCX desktop — the common case. Nothing for
        // try_write_etd_costs() to ever read regardless of what we measure,
        // so this must skip calibration entirely, not just shrink it.
        let mut topo = zeroed_topo();
        topo.llc_cpu_mask[0] = 0xFF; // CPUs 0-7, one LLC
        assert!(select_etd_pairs(&topo).is_empty());
    }

    #[test]
    fn two_equal_llcs_get_exactly_the_sample_cap() {
        let mut topo = zeroed_topo();
        topo.llc_cpu_mask[0] = 0x00FF; // CPUs 0-7
        topo.llc_cpu_mask[1] = 0xFF00; // CPUs 8-15
        let pairs = select_etd_pairs(&topo);
        assert_eq!(pairs.len(), 3, "expected the 3-sample cap for two same-size LLCs");
        for &(a, b) in &pairs {
            assert!(a < 8, "first element {a} should come from LLC 0 (CPUs 0-7)");
            assert!((8..16).contains(&b), "second element {b} should come from LLC 1 (CPUs 8-15)");
        }
        // All samples distinct — spread_indices() shouldn't repeat an index.
        let mut sorted = pairs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), pairs.len(), "samples should be distinct pairs");
    }

    #[test]
    fn small_llc_caps_the_sample_count() {
        // LLC 0 only has 2 CPUs — the cap must follow the smaller side, not
        // always try for SAMPLES_PER_LLC_PAIR regardless of availability.
        let mut topo = zeroed_topo();
        topo.llc_cpu_mask[0] = 0b11; // CPUs 0-1
        topo.llc_cpu_mask[1] = 0xFF00; // CPUs 8-15
        let pairs = select_etd_pairs(&topo);
        assert_eq!(pairs.len(), 2, "capped by the 2-CPU LLC, not the 3-sample default");
        for &(a, b) in &pairs {
            assert!(a < 2);
            assert!((8..16).contains(&b));
        }
    }

    #[test]
    fn three_llcs_only_pairs_cross_llc_never_within() {
        let mut topo = zeroed_topo();
        topo.llc_cpu_mask[0] = 0x0F; // CPUs 0-3
        topo.llc_cpu_mask[1] = 0xF0; // CPUs 4-7
        topo.llc_cpu_mask[2] = 0x0F00; // CPUs 8-11
        let pairs = select_etd_pairs(&topo);
        // 3 unique LLC pairs (0,1) (0,2) (1,2), capped at min(3, 4) = 3 each.
        assert_eq!(pairs.len(), 9);
        for &(a, b) in &pairs {
            let llc_of = |cpu: usize| -> usize {
                if cpu < 4 { 0 } else if cpu < 8 { 1 } else { 2 }
            };
            assert_ne!(llc_of(a), llc_of(b), "pair ({a}, {b}) should cross LLCs, not stay within one");
        }
    }
}
