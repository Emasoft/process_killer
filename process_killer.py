#!/usr/bin/env python3
"""
Process Killer - Memory Leak Detector and Killer for macOS
==========================================================

A macOS watchdog that

1. **Detects persistent memory leaks** with linear-regression analysis and kills
   the offender after a configurable number of confirmations.
2. **Guards against system-wide memory pressure**: when total RAM exceeds a
   “high” threshold (default 90 %) it frees memory by terminating the *most
   suspicious* user processes until usage falls below a “low” threshold
   (default 85 %).
3. **Logs every kill** (reason = “leak” or “pressure”) and, if a process keeps
   respawning and re-filling memory, raises a native macOS notification so you
   can hunt the parent down yourself.
4. **Optionally restricts monitoring to iTerm2-spawned processes**
   (`--iterm-only`), useful when you want to sandbox experiments launched from
   a terminal while leaving the rest of the desktop alone.
5. Ships with an *augmented* critical-process whitelist to avoid destabilising
   the system.
6. **Two operation modes**:
   - Protection Mode (default): Only kills leaks when system RAM is high (≥85%)
   - Hunting Mode: Aggressively kills all detected leaks regardless of RAM
7. **Docker container monitoring** (--docker): Tracks and kills containers with
   memory leaks using the same detection algorithms

Optimal defaults are chosen for a 16-32 GB Mac running Sonoma (14.x), but
every heuristic can be tuned at runtime.

────────────────────────────────────────────────────────────────────────────
USAGE EXAMPLES
────────────────────────────────────────────────────────────────────────────
# 1) Ad-hoc run with defaults
sudo ./process_killer.py

# 2) More aggressive leak detection (steeper slope, larger growth window)
sudo ./process_killer.py --slope 30 --growth 150 --history 10

# 3) Guard only what you start from iTerm2
sudo ./process_killer.py --iterm-only

# 4) Install as a LaunchDaemon that starts at boot
sudo ./process_killer.py --install-daemon

# 5) Raise a notification after the same (name,parent) gets killed 5 × in 15 min
sudo ./process_killer.py --notify-threshold 5 --notify-window 900

# 6) Run in hunting mode to kill all leaks regardless of RAM usage
sudo ./process_killer.py --hunting-mode

# 7) Run in protection mode with custom threshold (only kill when RAM ≥ 90%)
sudo ./process_killer.py --protection-mode --leak-threshold 90

# 8) Monitor both processes and Docker containers
sudo ./process_killer.py --docker --slope 15 --growth 30
────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import functools
import importlib.metadata
import json
import math
import os
import platform
import plistlib
import pwd
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import TypedDict

import psutil

# Version information
try:
    from _version import __version__
except ImportError:
    # The wheel contains only this file, so ask the installed package instead.
    try:
        __version__ = importlib.metadata.version("process-killer")
    except importlib.metadata.PackageNotFoundError:
        __version__ = "unknown"

# ──────────────────────────── Heuristic defaults ────────────────────────────
DEF_SAMPLE_INT = 5  # s between samples
DEF_HISTORY_LEN = 6  # samples / regression window
DEF_GROW_MB = 50  # net growth inside window
DEF_SLOPE_MB_MIN = 20  # slope (MB/min) inside window
DEF_CONFIRMATIONS = 2  # bad windows before kill
DEF_GRACE_SEC = 60  # ignore first N s of process life
DEF_COOLDOWN_SEC = 300  # forgiveness after plateau

DEF_HIGH_PCT = 90  # trigger pressure relief at ≥
DEF_LOW_PCT = 85  # stop pressure relief at ≤
DEF_RECENT_SEC = 180  # “very young process” window
DEF_CHILD_WEIGHT = 5  # score bump per child proc

DEF_NOTIFY_THRESHOLD = 3  # kills before notification
DEF_NOTIFY_WINDOW_SEC = 600  # look-back window for recidivism
DEF_LEAK_THRESHOLD_PCT = 85  # min RAM % to kill leaks in protection mode

# Dynamic adjustment factors
ADJUST_INTERVAL_SEC = 30  # how often to adjust parameters

# ───────────────────────────────  Files / paths ─────────────────────────────
LOG_FILE = Path.home() / "memory_leak_killer.log"
DAEMON_PLIST_PATH = "/Library/LaunchDaemons/com.memoryleakkiller.monitor.plist"

# What list_processes() finds out about each process.
LISTED = ["pid", "ppid", "name", "status", "memory_info", "create_time", "cpu_times"]

# ──────────────────────  Critical processes never to kill  ──────────────────
# (union of Apple default daemons, GUI essentials, security agents, etc.)
WHITELIST = {
    # Kernels & launchers
    "kernel_task",
    "launchd",
    "launchservicesd",
    # UI core
    "WindowServer",
    "Dock",
    "SystemUIServer",
    "Spotlight",
    "Finder",
    "ControlCenter",
    "NotificationCenter",
    # I/O + system daemons
    "syslogd",
    "UserEventAgent",
    "fseventsd",
    "diskarbitrationd",
    "locationd",
    "powerd",
    "hidd",
    "bluetoothd",
    "usbd",
    "cfprefsd",
    "configd",
    "mds",
    "mdworker",
    "mds_stores",
    "systemstats",
    "pboard",
    # Security / entitlement
    "securityd",
    "syspolicyd",
    "amfid",
    "trustd",
    "tccd",
    "sandboxd",
    # Misc Apple
    "rapportd",
    "notifyd",
    "distnoted",
    "opendirectoryd",
    "loginwindow",
    "accountsd",
    "sharingd",
    "coreservicesd",
    "lsd",
    "storeaccountd",
    # Docker daemon itself (but not containers)
    "com.docker.backend",
    "dockerd",
    "containerd",
    # Slowing these down is felt at once
    "coreaudiod",
    "logd",
    "runningboardd",
    "backboardd",
    "corebrightnessd",
}


# ──────────────────────────────  Data structures  ───────────────────────────
@dataclass
class SystemInfo:
    """System configuration and capabilities."""

    total_ram_gb: float
    cpu_count: int
    macos_version: str

    @classmethod
    def detect(cls) -> SystemInfo:
        """Detect current system configuration."""
        vm = psutil.virtual_memory()
        cpu_count = psutil.cpu_count(logical=True)
        return cls(
            total_ram_gb=vm.total / (1024**3),
            cpu_count=cpu_count if cpu_count is not None else 1,
            macos_version=platform.mac_ver()[0],
        )

    def optimize_params(self, args: argparse.Namespace) -> None:
        """Adjust parameters based on system configuration."""
        # Smaller systems need tighter monitoring
        if self.total_ram_gb <= 8:
            args.slope = min(args.slope, 10)
            args.growth = min(args.growth, 25)
            args.interval = min(args.interval, 3)
            args.high = min(args.high, 85)
            args.low = min(args.low, 80)
            args.leak_threshold = min(args.leak_threshold, 75)
        elif self.total_ram_gb <= 16:
            args.slope = min(args.slope, 15)
            args.growth = min(args.growth, 40)
            args.interval = min(args.interval, 4)
            args.high = min(args.high, 88)
            args.low = min(args.low, 83)
            args.leak_threshold = min(args.leak_threshold, 80)
        # Larger systems can be more relaxed
        elif self.total_ram_gb >= 64:
            args.interval = max(args.interval, 8)
            args.grace = max(args.grace, 90)

        # CPU-bound adjustment
        if self.cpu_count <= 4:
            args.interval = max(args.interval, 6)  # Less frequent monitoring

        log(f"System: {self.total_ram_gb:.1f}GB RAM, {self.cpu_count} CPUs, macOS {self.macos_version}")
        log(f"Optimized params: slope={args.slope}, growth={args.growth}, interval={args.interval}")


@dataclass
class DynamicParams:
    """Parameters that adjust during runtime based on pressure."""

    base_slope: float
    base_growth: float
    base_confirmations: int
    current_slope: float
    current_growth: float
    current_confirmations: int
    last_adjust: float = 0.0
    pressure_factor: float = 1.0

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> DynamicParams:
        """Initialize from command line arguments."""
        slope_bps = args.slope * 1024**2 / 60
        growth_b = args.growth * 1024**2
        return cls(
            base_slope=slope_bps,
            base_growth=growth_b,
            base_confirmations=args.conf,
            current_slope=slope_bps,
            current_growth=growth_b,
            current_confirmations=args.conf,
        )

    def adjust_for_pressure(self, vm_percent: float) -> None:
        """Tighten parameters when memory pressure increases."""
        now = time.time()
        if now - self.last_adjust < ADJUST_INTERVAL_SEC:
            return

        self.last_adjust = now

        # Calculate pressure factor (0.5 to 1.0)
        if vm_percent >= 90:
            self.pressure_factor = 0.5
        elif vm_percent >= 85:
            self.pressure_factor = 0.6
        elif vm_percent >= 80:
            self.pressure_factor = 0.7
        elif vm_percent >= 75:
            self.pressure_factor = 0.85
        else:
            self.pressure_factor = 1.0

        # Apply pressure factor
        self.current_slope = self.base_slope * self.pressure_factor
        self.current_growth = self.base_growth * self.pressure_factor
        self.current_confirmations = max(1, int(self.base_confirmations * self.pressure_factor))

        if self.pressure_factor < 1.0:
            log(f"Adjusted params for {vm_percent:.1f}% RAM: slope factor={self.pressure_factor:.2f}")


@dataclass
class ProcTracker:
    rss_hist: deque[tuple[float, int]] = field(default_factory=lambda: deque(maxlen=DEF_HISTORY_LEN))
    suspect_runs: int = 0
    exempt_until: float = 0.0
    growth_rate: float = 0.0  # Track growth rate for predictive killing
    started: float | None = None  # start time of the process

    @property
    def full(self) -> bool:
        return len(self.rss_hist) == self.rss_hist.maxlen

    def add(self, rss: int) -> None:
        self.rss_hist.append((time.time(), rss))

    def reset(self) -> None:
        self.suspect_runs = 0


class ContainerStats(TypedDict):
    name: str
    memory_usage_bytes: int


# Type definitions
KillRecord = dict[tuple[str, str], list[float]]  # (proc_name, parent_name) → kill timestamps

# Global state - consider thread safety if ever made concurrent
ProcessTable: defaultdict[int, ProcTracker] = defaultdict(ProcTracker)
Recidivism: KillRecord = defaultdict(list)
DockerContainers: defaultdict[str, ProcTracker] = defaultdict(ProcTracker)  # container_id → tracker


# ─────────────────────────────  Tiny helpers  ───────────────────────────────
def log(msg: str) -> None:
    """Log message with automatic rotation at 50MB."""
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    # Rotate log if it gets too large (50MB)
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 50 * 1024 * 1024:
            backup = LOG_FILE.with_suffix(".old")
            if backup.exists():
                backup.unlink()
            LOG_FILE.rename(backup)
    except OSError:
        pass  # Continue logging even if rotation fails

    try:
        with LOG_FILE.open("a", encoding="utf-8") as fp:
            fp.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}\n")
    except OSError:
        pass  # Fail silently to avoid disrupting monitoring


def is_critical_threat(trk: ProcTracker, vm_percent: float, sys_info: SystemInfo) -> bool:
    """Predict if a process will crash the system before next check."""
    if not trk.full or trk.growth_rate <= 0:
        return False

    # Estimate time until system crash
    available_mb = (100 - vm_percent) * sys_info.total_ram_gb * 1024 / 100
    growth_mb_per_min = trk.growth_rate * 60 / (1024 * 1024)  # Convert bytes/sec to MB/min

    # Avoid division by zero and handle very slow growth
    if growth_mb_per_min < 1.0:  # Less than 1 MB/min is not a critical threat
        return False

    time_to_crash_min = available_mb / growth_mb_per_min

    # Kill if crash likely within 2 check intervals (2 minutes)
    return time_to_crash_min < 2.0


def should_kill_leak(args: argparse.Namespace) -> bool:
    """Determine if we should kill memory leaks based on mode and memory usage."""
    if hasattr(args, "hunting_mode") and args.hunting_mode:
        return True  # Always kill leaks in hunting mode

    # In protection mode, only kill if memory is high
    vm = psutil.virtual_memory()
    leak_threshold = getattr(args, "leak_threshold", DEF_LEAK_THRESHOLD_PCT)
    return bool(vm.percent >= leak_threshold)


def notify(title: str, message: str) -> None:
    """
    Fire a macOS user notification via AppleScript.
    Runs best when invoked as root from launchd (no extra privileges needed).
    """
    # The text goes in as arguments, never into the script: a process can choose its own name,
    # and this may run as root.
    script = ["on run argv", "display notification (item 1 of argv) with title (item 2 of argv)", "end run"]
    command = ["osascript", *(part for line in script for part in ("-e", line)), "--", message, title]
    with contextlib.suppress(subprocess.TimeoutExpired):
        subprocess.run(command, capture_output=True, check=False, timeout=5)


def window_stats(hist: deque[tuple[float, int]]) -> tuple[float, int]:
    """Return (slope_bytes_per_sec, net_growth_bytes) for one window."""
    n = len(hist)
    if n == 0:
        return 0.0, 0
    if n == 1:
        return 0.0, 0
    xs = [t for t, _ in hist]
    ys = [v for _, v in hist]
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    denom = sum((x - mean_x) ** 2 for x in xs)
    if denom < 1e-9:  # More robust near-zero check
        return 0.0, ys[-1] - ys[0]
    slope = sum((x - mean_x) * (y - mean_y) for x, y in hist) / denom
    return slope, ys[-1] - ys[0]


def is_leaking(trk: ProcTracker, slope_limit_bps: float, growth_limit_b: float, pos_ratio: float = 0.8) -> bool:
    """Return True if the rss history matches our definition of a leak."""
    if not trk.full:
        return False
    slope, growth = window_stats(trk.rss_hist)
    nondecr = sum(1 for i in range(1, len(trk.rss_hist)) if trk.rss_hist[i][1] >= trk.rss_hist[i - 1][1])
    return nondecr / (len(trk.rss_hist) - 1) >= pos_ratio and slope > slope_limit_bps and growth > growth_limit_b


def own_process_tree() -> set[int]:
    """PIDs this tool must never kill: itself and the processes it was started from."""
    me = psutil.Process()
    pids = {me.pid}
    with contextlib.suppress(psutil.Error):
        pids.update(parent.pid for parent in me.parents())
    return pids


def is_descendant_of_iterm(proc: psutil.Process) -> bool:
    """True if *any* ancestor is iTerm2 (GUI or helper)."""
    try:
        for anc in proc.parents():
            try:
                name = anc.name()
                exe = anc.exe() or ""
                if name.startswith("iTerm2") or "iTerm.app" in exe:
                    return True
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error):
        pass
    return False


def get_docker_container_stats() -> dict[str, ContainerStats]:
    """Get memory stats for all running Docker containers."""
    try:
        # Get container stats in JSON format
        result = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if result.returncode != 0:
            if result.returncode == 127:  # Command not found
                log("Docker command not found. Please install Docker.")
            return {}

        stats: dict[str, ContainerStats] = {}
        for line in result.stdout.strip().split("\n"):
            if line:
                data = json.loads(line)
                # Safely get container ID
                container_id = data.get("Container", "")
                if not container_id:
                    continue
                container_id = container_id[:12]

                # Parse memory usage (e.g., "1.5GiB / 2GiB")
                mem_usage = data.get("MemUsage", "0B / 0B")
                usage_parts = mem_usage.split(" / ")
                if len(usage_parts) == 2:
                    stats[container_id] = {
                        "name": data.get("Name", container_id),
                        "memory_usage_bytes": parse_memory_string(usage_parts[0]),
                    }
        return stats
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        log(f"Error parsing Docker stats: {e}")
        return {}
    except Exception as e:
        log(f"Unexpected error getting Docker stats: {e}")
        return {}


def parse_memory_string(mem_str: str) -> int:
    """Parse Docker memory string (e.g., '1.5GiB') to bytes."""
    mem_str = mem_str.strip()
    match = re.match(r"([0-9.]+)\s*([A-Za-z]+)", mem_str)
    if not match:
        return 0

    value = float(match.group(1))
    unit = match.group(2).upper()

    multipliers = {
        "B": 1,
        "KB": 1024,
        "KIB": 1024,
        "MB": 1024**2,
        "MIB": 1024**2,
        "GB": 1024**3,
        "GIB": 1024**3,
        "TB": 1024**4,
        "TIB": 1024**4,
    }

    return int(value * multipliers.get(unit, 1))


def kill_docker_container(container_id: str, container_name: str, reason: str, args: argparse.Namespace) -> None:
    """Kill a Docker container."""
    if args.dry_run:
        log(f"[DRY RUN] Would kill container {container_id} ({container_name}), reason={reason}")
        return
    try:
        # First try to stop gracefully
        result = subprocess.run(["docker", "stop", "-t", "10", container_id], capture_output=True, text=True, check=False, timeout=15)
        if result.returncode != 0:
            log(f"Failed to stop container {container_id} ({container_name}): {result.stderr.strip()}")
            return

        msg = f"Killed Docker container {container_id} ({container_name}), reason={reason}"
        print(f"[{reason.upper()}] {msg}")
        log(msg)

        # Update recidivism tracking
        key = (f"docker:{container_name}", "docker")
        now = time.time()
        Recidivism[key].append(now)
        Recidivism[key] = [t for t in Recidivism[key] if now - t <= args.notify_window]

        if len(Recidivism[key]) >= args.notify_threshold:
            notify(
                "Docker Container Memory Leak",
                f"Container {container_name} killed {len(Recidivism[key])}× in {args.notify_window // 60} minutes",
            )
            Recidivism[key].clear()
    except Exception as e:
        log(f"Failed to kill container {container_id}: {e}")


# ───────────────────────────── Kill wrapper  ────────────────────────────────
def kill_process(proc: psutil.Process, reason: str, slope_mb_min: float, args: argparse.Namespace) -> None:
    """
    Wrapper that:
      • kills the process,
      • logs with explicit reason,
      • updates recidivism table,
      • fires notification if repeated offender.
    """
    try:
        pid = proc.pid
        name = proc.name()
        rss_mb = proc.memory_info().rss / 1024 / 1024
        try:
            parent = proc.parent()
            parent_name = parent.name() if parent else "—"
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            parent_name = "—"
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return

    if args.dry_run:
        log(f"[DRY RUN] Would kill PID {pid} ({name}), rss={rss_mb:.1f} MB, reason={reason}")
        return

    try:
        # Try SIGTERM first, then SIGKILL if needed
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    except psutil.NoSuchProcess:
        return
    except (psutil.AccessDenied, psutil.TimeoutExpired, OSError) as e:
        if reason != "pressure":  # pressure relief tries every process, so this would flood the log
            log(f"Failed to kill PID {pid} ({name}), reason={reason}: {e}")
        return

    msg = f"Killed PID {pid} ({name}) parent={parent_name} rss={rss_mb:.1f} MB, slope≈{slope_mb_min:.1f} MB/min, reason={reason}"
    print(f"[{reason.upper()}] {msg}")
    log(msg)

    # Only now: the notification can take seconds, and it must not announce a kill that failed.
    if reason == "critical-leak":
        notify("CRITICAL Memory Leak!", f"{name} (PID {pid}) used {rss_mb:.0f}MB and grew rapidly. Killed to prevent system crash.")

    # ── recidivism tracking & notification ─────────────────────────────
    key = (name, parent_name)
    now = time.time()
    Recidivism[key].append(now)
    # keep list trimmed to window
    Recidivism[key] = [t for t in Recidivism[key] if now - t <= args.notify_window]
    if len(Recidivism[key]) >= args.notify_threshold:
        title = "Memory Leak Killer"
        body = f"{name} (parent: {parent_name}) was killed {len(Recidivism[key])}× in the last {args.notify_window // 60} minutes."
        notify(title, body)
        # prevent notification spam by clearing records
        Recidivism[key].clear()


# ─────────────────────  Memory-pressure relief routine  ─────────────────────
def count_descendants(parents: dict[int, int | None]) -> Counter[int]:
    """How many processes run below each one, from a table of parents. Asking psutil per process takes seconds."""
    counts: Counter[int] = Counter()
    for pid in parents:
        seen = {pid}
        above = parents.get(pid)
        while above and above not in seen:
            counts[above] += 1
            seen.add(above)
            above = parents.get(above)
    return counts


def pressure_relief(args: argparse.Namespace, slope_limit_bps: float) -> None:  # noqa: ARG001
    vm = psutil.virtual_memory()
    if vm.percent < args.high:
        return

    models: set[int] = set()
    if vm.percent < RAM_CRITICAL_PCT:
        # A loaded AI model is meant to fill the memory. Spare it, and do not kill everything else for it.
        sizes = {proc: footprint(proc.pid) for proc in list_processes()}
        models = ai_model_pids(proc for proc, size in sizes.items() if size >= BIG_PROCESS)
        share = sum(size for proc, size in sizes.items() if proc.pid in models) / vm.total * 100
        if vm.percent - share < args.high:
            return

    print(f"[PRESSURE] RAM {vm.percent:.1f}% ≥ {args.high}%—relieving…")
    log(f"Pressure {vm.percent:.1f}%: starting relief")
    descendants = count_descendants({proc.pid: proc.info["ppid"] for proc in list_processes()})

    now = time.time()
    protected_pids = own_process_tree()
    candidates: list[tuple[float, psutil.Process | tuple[str, str], float]] = []  # score, process or (container id, name), slope

    for proc in list_processes():
        try:
            if proc.pid in protected_pids or proc.pid in models or is_exempt(proc, args):
                continue
            if hasattr(args, "iterm_only") and args.iterm_only and not is_descendant_of_iterm(proc):
                continue

            pid = proc.pid
            trk = ProcessTable.get(pid)
            slope_bps, _ = window_stats(trk.rss_hist) if (trk and trk.full) else (0.0, 0)
            slope_mb_min = slope_bps * 60 / (1024**2)

            create_time = proc.info.get("create_time", now)
            age = now - create_time

            child_cnt = descendants[pid]

            memory_info = proc.info.get("memory_info")
            if not memory_info:
                continue
            rss_mb = memory_info.rss / 1024 / 1024

            score = (trk.suspect_runs if trk else 0) * 20 + slope_mb_min * 2 + max(0, (args.recent - age) / args.recent) * 10 + child_cnt * args.child_wt + rss_mb / 100

            candidates.append((score, proc, slope_mb_min))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Also consider Docker containers if enabled
    if hasattr(args, "docker") and args.docker:
        container_stats = get_docker_container_stats()
        for container_id, stats in container_stats.items():
            if stats["name"] in args.exempt:
                continue
            trk = DockerContainers.get(container_id)
            if trk and trk.full:
                slope_bps, _ = window_stats(trk.rss_hist)
                slope_mb_min = slope_bps * 60 / (1024**2)
                memory_mb = stats["memory_usage_bytes"] / 1024 / 1024

                score = (trk.suspect_runs) * 20 + slope_mb_min * 2 + memory_mb / 100

                candidates.append((score, (container_id, stats["name"]), slope_mb_min))

    for _score, target, slope_mb_min in sorted(candidates, key=lambda c: c[0], reverse=True):
        if isinstance(target, psutil.Process):
            kill_process(target, "pressure", slope_mb_min, args)
            if args.dry_run:
                return  # nothing is freed, so this would go on through every process
        else:
            container_id, container_name = target
            kill_docker_container(container_id, container_name, "pressure", args)

        if psutil.virtual_memory().percent <= args.low:
            print(f"✓ RAM now {psutil.virtual_memory().percent:.1f}% ≤ {args.low}%")
            break
    else:
        print("! Pressure persists—no remaining candidates.")


# ─────────────  Keep the Mac responsive: CPU hogs, strays, zombies  ─────────
# The stray rules follow two Claude Code mods, node-close (c) AnnihilationWizard and
# rest-in-pid (c) jwchang0206, both MIT, widened from one session to the whole system.
SMOOTH_SEC = 15  # time constant of the smoothed CPU usage
BUSY_SEC = 30  # the Mac counts as busy after this long above --cpu-high
BACKGROUND_PRIORITY = 4  # what macOS gives a program in background mode
CALM_SEC = 60  # full speed comes back after this long below it
LONE_FACTOR = 5  # a hog on a Mac that is not busy may run this many times longer
STRAY_CHECK_SEC = 30
CLAUDE_STRAY_SEC = 120  # started by a Claude session that has ended
NODE_STRAY_SEC = 600  # Node, or a tool of a Node project, whose parent is gone
ZOMBIE_SEC = 600
RAM_CRITICAL_PCT = 97  # from here on, pressure relief no longer spares AI models
BIG_PROCESS = 300 * 1024**2

# setpriority(2) on macOS: background mode, which moves a process to the efficiency cores.
PRIO_DARWIN_PROCESS, PRIO_DARWIN_BG = 4, 0x1000

SYSTEM_PATHS = re.compile(r"^/(System|usr/libexec|usr/sbin|usr/lib|sbin)/")
APP_PATHS = re.compile(r"^/(System|Applications|Library|usr/libexec|usr/sbin|sbin)/")
TOOLCHAIN_PATHS = re.compile(r"^/(Library/Java|Library/Developer/CommandLineTools|Library/Frameworks/Python\.framework|Applications/Xcode[^/]*\.app/Contents/Developer)/")
INTERPRETER = re.compile(r"^(python|node|bun|deno|ruby|uv|sh$|bash$|zsh$)", re.I)
NODE_NAME = re.compile(r"^(node(js)?|bun|deno)$")
KEEPERS = {"tmux", "screen", "zellij", "PM2", "pm2", "mosh-server", "sshd", "login"}

AI_NAME = re.compile(
    r"llama|ggml|gguf|kobold|^lms$|lm[ _-]?studio|mlx|mplx|plllm|vllm|whisper|parakeet|diffusion|comfyui|gpt4all|draw ?things|llm-ext|^(sd|sd-cli|sd-server|exo|jan)$",
    re.I,
)
AI_PATH = re.compile(r"/(LM Studio|vMLX|Ollama|Jan|GPT4All|Draw Things|MLX Core|StartComfyUI)\.app/|/\.lmstudio/|/\.?llm-externalizer/|/ComfyUI/|/(llama\.cpp|stable-diffusion\.cpp)/", re.I)
AI_FILE = re.compile(r"/(libmlx|mlx\.metallib|libllama|libggml|libwhisper|libstable-diffusion|libtorch|libonnxruntime|liblmstudio)|\.(gguf|ggml|safetensors)$", re.I)

ProcKey = tuple[int, float]  # PID and start time: a reused PID is another process
AiModels: set[ProcKey] = set()  # processes found to run an AI model
KnownProcesses: dict[ProcKey, tuple[psutil.Process, float, str, str]] = {}  # from the last listing, by PID and start: process, start as psutil has it, short and full name


def key_of(proc: psutil.Process) -> ProcKey:
    return proc.pid, proc.create_time()


def program_names(proc: psutil.Process) -> tuple[list[str], str]:
    """The names a process goes by (program, and the script or module it runs), and their paths."""
    argv = proc.cmdline()
    paths = [proc.name(), *argv[:1]]
    if argv and INTERPRETER.match(os.path.basename(argv[0])) and not {"-c", "-e"} & set(argv[1:4]):  # those are followed by code, not by a name
        paths += [part for part in argv[1:] if not part.startswith("-")][:1]
    with contextlib.suppress(psutil.AccessDenied, FileNotFoundError):
        paths.append(proc.exe())
    return [os.path.basename(path) for path in paths], "\n".join(paths)


def files_in_use(proc: psutil.Process) -> Iterator[str]:
    """The files that a process has open or mapped into its memory. A model is usually mapped.

    Asked directly, because on a Mac that is full or overloaded lsof may not start, or take too long.
    """
    yield from (file.path for file in proc.open_files())
    region, address = ctypes.create_string_buffer(1272), 0  # struct proc_regionwithpathinfo: address and size at 80, path at 248
    while libproc().proc_pidinfo(proc.pid, 8, ctypes.c_uint64(address), region, 1272) == 1272:
        yield region.raw[248:].split(b"\0")[0].decode(errors="replace")
        start, size = struct.unpack_from("=QQ", region, 80)
        address = start + max(size, 1)
    if not address:
        raise psutil.AccessDenied(proc.pid)


def ai_model_pids(procs: Iterable[psutil.Process]) -> set[int]:
    """Which of these run an AI model: by name, or by a loaded AI library or model file, whatever the name."""
    found: set[int] = set()
    for proc in procs:
        try:
            key = key_of(proc)
            if key not in AiModels:
                names, paths = program_names(proc)
                if not any(AI_NAME.search(name) for name in names) and not AI_PATH.search(paths) and not any(AI_FILE.search(path) for path in files_in_use(proc)):
                    continue
                AiModels.add(key)
        except psutil.NoSuchProcess:
            continue
        except (psutil.Error, OSError):
            pass  # cannot tell, so spare it this time
        found.add(proc.pid)
    return found


@functools.cache
def libproc() -> ctypes.CDLL:
    return ctypes.CDLL("/usr/lib/libproc.dylib")


@functools.cache
def libc() -> ctypes.CDLL:
    return ctypes.CDLL(None)


@functools.cache
def seconds_per_tick() -> float:
    ratio = (ctypes.c_uint32 * 2)()
    libc().mach_timebase_info(ratio)
    return ratio[0] / ratio[1] / 1e9


def process_table() -> list[tuple[int, int, float, int, str]] | None:
    """PID, parent, start time, state and short name of all processes, with one question to macOS.

    None when this is not macOS, or when the answer does not have the layout it had until now.
    """
    if sys.platform != "darwin":
        return None
    mib, size, record = (ctypes.c_int * 3)(1, 14, 0), ctypes.c_size_t(0), 648  # KERN_PROC_ALL, sizeof(struct kinfo_proc)
    libc().sysctl(mib, 3, None, ctypes.byref(size), None, 0)
    size.value += 200 * record  # for processes that start in between
    answer = ctypes.create_string_buffer(size.value)
    if libc().sysctl(mib, 3, answer, ctypes.byref(size), None, 0) != 0:
        return None
    raw, rows = answer.raw[: size.value], []
    for at in range(0, len(raw) - record + 1, record):
        seconds, microseconds = struct.unpack_from("=qi", raw, at)
        pid, ppid = struct.unpack_from("=i", raw, at + 40)[0], struct.unpack_from("=i", raw, at + 560)[0]
        rows.append((pid, ppid, seconds + microseconds / 1e6, raw[at + 36], raw[at + 243 : at + 260].split(b"\0")[0].decode(errors="replace")))
    # This process is known well enough to notice another layout: it runs, and its parent, start and name are known.
    me = psutil.Process()
    is_known = any(row[:2] == (me.pid, os.getppid()) and abs(row[2] - me.create_time()) < 1 and row[3] == 2 and row[4] and me.name().startswith(row[4][:15]) for row in rows)
    return rows if is_known else None


def list_processes() -> list[psutil.Process]:
    """All processes, each with the fields of LISTED in `info`, as from psutil.process_iter().

    psutil asks macOS several times about each process. With 1100 processes that took 100 ms, 2 percent
    of a core all the time. Every listing replaces the `info` of the processes.
    """
    rows = process_table()
    if rows is None:
        return list(psutil.process_iter(LISTED))
    known, listed = dict(KnownProcesses), []
    KnownProcesses.clear()
    usage = (ctypes.c_uint64 * 12)()  # struct proc_taskinfo: virtual and resident size, user and system time
    for pid, ppid, started, state, short_name in sorted(rows):
        try:
            proc, created, seen_as, name = known.get((pid, started)) or (psutil.Process(pid), None, None, "")
            if created is None:
                created = proc.create_time()
            if seen_as != short_name:  # new, or it runs another program now
                name = proc.name()
        except psutil.NoSuchProcess:  # it has ended
            continue
        except psutil.Error:
            created, name = started, short_name
        KnownProcesses[pid, started] = proc, created, short_name, name
        is_readable = libproc().proc_pidinfo(pid, 4, ctypes.c_uint64(0), usage, 96) == 96
        proc.info = {
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "status": psutil.STATUS_ZOMBIE if state == 5 else psutil.STATUS_RUNNING,
            "create_time": created,
            "memory_info": SimpleNamespace(rss=usage[1]) if is_readable else None,
            "cpu_times": SimpleNamespace(user=usage[2] * seconds_per_tick(), system=usage[3] * seconds_per_tick()) if is_readable else None,
        }
        listed.append(proc)
    return listed


def finished_children_seconds(pid: int) -> float:
    """CPU time of the children that a process has collected. A build does nearly all its work in them."""
    usage = (ctypes.c_uint64 * 18)()  # struct rusage_info_v1: version 0, then the times of the children
    if sys.platform != "darwin" or libproc().proc_pid_rusage(pid, 1, ctypes.byref(usage)) != 0:
        return 0.0
    return (usage[12] + usage[13]) * seconds_per_tick()


def footprint(pid: int) -> int:
    """Memory a process is charged for, in bytes. RSS leaves out GPU memory, where MLX keeps its models."""
    usage = (ctypes.c_uint64 * 12)()  # struct rusage_info_v0: a 16 byte UUID, then ten counters
    if sys.platform != "darwin" or libproc().proc_pid_rusage(pid, 0, ctypes.byref(usage)) != 0:
        return 0
    return int(usage[9])


def is_slowed(pid: int) -> bool:
    """True when somebody else put this process in background mode, directly or through its parent."""
    record = (ctypes.c_uint32 * 34)()  # struct proc_bsdinfo, which starts with the flags
    if sys.platform != "darwin" or libproc().proc_pidinfo(pid, 3, ctypes.c_uint64(0), record, 136) != 136:
        return False
    return bool(record[0] & 0x10000)  # PROC_FLAG_EXT_DARWINBG


def running_threads(pid: int) -> tuple[int, int]:
    """How many threads have a core or wait for one, and the priority of the process.

    This shows a hog that is too slow to use much CPU.
    """
    record = (ctypes.c_uint32 * 24)()  # struct proc_taskinfo: six 64 bit counters, then twelve of 32 bits
    if sys.platform != "darwin" or libproc().proc_pidinfo(pid, 4, ctypes.c_uint64(0), record, 96) != 96:
        return 0, 0
    return int(record[22]), int(record[23])


def ignores_hangup(pid: int) -> bool:
    """True for a process started with nohup. Node resets this, so it is never recognised there."""
    if sys.platform != "darwin":
        return False
    mib, record, size = (ctypes.c_int * 4)(1, 14, 1, pid), ctypes.create_string_buffer(1024), ctypes.c_size_t(1024)  # KERN_PROC_PID
    if libc().sysctl(mib, 4, record, ctypes.byref(size), None, 0) != 0 or size.value < 236 or int.from_bytes(record.raw[40:44], sys.byteorder) != pid:
        return True  # cannot tell, so spare it
    return bool(record.raw[232] & 1)  # struct kinfo_proc: p_pid at 40, p_sigignore at 232


def front_app_pid() -> int | None:
    """PID of the app the user is working in, or None when it cannot be found out."""
    try:
        user = os.stat("/dev/console").st_uid
        as_user = ["launchctl", "asuser", str(user)] if os.geteuid() == 0 else []
        front = subprocess.run([*as_user, "lsappinfo", "front"], capture_output=True, text=True, check=False, timeout=5).stdout.strip()
        info = subprocess.run([*as_user, "lsappinfo", "info", "-only", "pid", front], capture_output=True, text=True, check=False, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r'"?pid"?\s*=\s*(\d+)', info)
    return int(match.group(1)) if match else None


def is_exempt(proc: psutil.Process, args: argparse.Namespace) -> bool:
    """Whitelisted, or named with --exempt: by its program, or by the script or module that it runs."""
    name = getattr(proc, "info", {}).get("name") or proc.name()  # asking again for each process costs a fifth of a cycle
    if name in WHITELIST or name in args.exempt:
        return True
    if not args.exempt:
        return False
    try:
        return not set(args.exempt).isdisjoint(program_names(proc)[0])
    except (psutil.Error, OSError):
        return False


def is_claude(proc: psutil.Process) -> bool:
    argv = proc.cmdline()
    return os.path.basename(argv[0] if argv else proc.name()).split(" ")[0] in {"claude", "claude.exe"} or any("@anthropic-ai/claude-code/cli" in part for part in argv[:2])


def is_session(group: CpuGroup) -> bool:
    for proc in group.rates:
        with contextlib.suppress(psutil.Error):
            if is_claude(proc):
                return True
    return False


def is_node_family(program: str) -> bool:
    """Node, a runtime like it, or a tool that a Node project has installed."""
    return bool(NODE_NAME.match(os.path.basename(program.split(" ")[0]))) or "/node_modules/" in program


def is_keeper(proc: psutil.Process) -> bool:
    """tmux, PM2 and the like: other programs live in them."""
    argv = proc.cmdline()
    return proc.name() in KEEPERS or (argv[0] if argv else "").split(" ")[0] in KEEPERS


def end_processes(procs: list[psutil.Process], reason: str, args: argparse.Namespace) -> int:
    """End these processes, in this order: SIGTERM, then SIGKILL for what is left. Returns how many ended."""
    named: list[tuple[psutil.Process, str]] = []
    for proc in procs:
        with contextlib.suppress(psutil.Error):
            named.append((proc, f"PID {proc.pid} ({proc.name()}), reason={reason}"))
    if args.dry_run:
        for _, text in named:
            log(f"[DRY RUN] Would kill {text}")
        return 0
    for proc, text in named:
        try:
            proc.terminate()  # psutil refuses when the PID was reused
        except psutil.AccessDenied:
            log(f"Failed to kill {text}: access denied")
        except psutil.NoSuchProcess:
            pass
    _, alive = psutil.wait_procs([proc for proc, _ in named], timeout=3)
    for proc in alive:
        with contextlib.suppress(psutil.Error):
            proc.kill()
    _, alive = psutil.wait_procs(alive, timeout=2)
    ended = 0
    for proc, text in named:
        if proc in alive:
            log(f"Failed to kill {text}: it is still running")
        else:
            ended += 1
            print(f"[{reason.upper()}] Killed {text}")
            log(f"Killed {text}")
    return ended


def with_descendants(proc: psutil.Process) -> list[psutil.Process]:
    """A process and everything below it, deepest first, so that no child is orphaned halfway."""
    return [*reversed(proc.children(recursive=True)), proc]


@dataclass
class CpuGroup:
    """One process group. A build is many short processes, so the group is what gets judged."""

    usage: float = 0.0  # smoothed, percent of one core
    wanted: float = 0.0  # the same for what it would use if it could, while it is slowed down
    hot_since: float | None = None
    slowed_at: float | None = None
    is_lone: bool = False  # slowed although the Mac was not busy
    is_tried: bool = False  # got its full speed back to see whether it is still a hog, and has been one since
    backoff: int = 1
    rates: dict[psutil.Process, float] = field(default_factory=dict)


class CpuGuard:
    """Slows down what keeps the CPU full for long, and kills it when that does not help."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.cores = psutil.cpu_count() or 1
        self.groups: dict[int, CpuGroup] = {}
        self.seconds: dict[ProcKey, float] = {}
        self.parents: dict[ProcKey, int | None] = {}
        self.sampled_at: float | None = None
        self.sampled_wall = 0.0
        self.system: tuple[float, float] | None = None  # busy and total seconds of all cores
        self.load = 0.0
        self.busy_since: float | None = None
        self.calm_since: float | None = None
        self.wait_until = 0.0
        self.touched: dict[ProcKey, int] = {}  # processes in slow mode because of this guard, and their group
        self.ending: set[ProcKey] = set()  # touched processes that were missing in the last listing
        self.is_unsure = False  # launchd did not answer, so a slow process may be left somewhere
        self.not_ours: set[ProcKey] = set()  # orphans that are slow for another reason, or not slow
        self.slow_since = 0.0
        self.state_file = LOG_FILE.with_suffix(".slowed.json")
        self.restore_after_crash()

    # ── measuring ────────────────────────────────────────────────────────────
    def measure(self, procs: list[psutil.Process], now: float) -> None:
        times = psutil.cpu_times()
        system = (sum(times) - times.idle, sum(times))
        seconds: dict[ProcKey, float] = {}
        rates: dict[int, dict[psutil.Process, float]] = defaultdict(dict)
        elapsed = now - self.sampled_at if self.sampled_at is not None else 0.0
        # The time of a finished child is added to its parent. Take off what was counted while it ran.
        parents: dict[ProcKey, int | None] = {}
        listed = {(proc.pid, proc.info["create_time"]) for proc in procs}
        collected: dict[int | None, float] = defaultdict(float)
        for key, spent in self.seconds.items():
            if key not in listed:
                collected[self.parents.get(key)] += spent
        for proc in procs:
            used, started = proc.info["cpu_times"], proc.info["create_time"]
            key = proc.pid, started
            if not used or proc.pid <= 1:
                if key in self.seconds:  # a zombie: its parent has not been charged for it yet
                    seconds[key], parents[key] = self.seconds[key], proc.info["ppid"]
                continue
            seconds[key], parents[key] = used.user + used.system + finished_children_seconds(proc.pid), proc.info["ppid"]
            before = self.seconds.get(key, 0.0 if started and started >= self.sampled_wall else None)
            if elapsed <= 0 or before is None:
                continue
            try:
                group = os.getpgid(proc.pid)
            except OSError:
                group = proc.pid
            rates[group][proc] = max(0.0, seconds[key] - before - collected.get(proc.pid, 0.0)) / elapsed * 100
        if elapsed > 0:
            weight = 1 - math.exp(-elapsed / SMOOTH_SEC)
            threads = {proc.pid: running_threads(proc.pid) for proc in procs}
            if self.system and system[1] > self.system[1]:
                in_use = (system[0] - self.system[0]) / (system[1] - self.system[1]) * 100
                # A hot Mac takes cores out of use, and they count as idle. So it is busy as well when
                # the programs want all cores, however few they get. Background programs do not count.
                wanted = sum(count for pid, (count, priority) in threads.items() if priority > BACKGROUND_PRIORITY and pid != os.getpid()) / self.cores * 100
                self.load += weight * (min(max(in_use, wanted), 100) - self.load)
            self.groups = {pgid: group for pgid, group in self.groups.items() if pgid in rates}
            for pgid, members in rates.items():
                group_state = self.groups.setdefault(pgid, CpuGroup())
                group_state.rates = members
                # Capped, because the whole time of a child that could not be read arrives at once.
                group_state.usage += weight * (min(sum(members.values()), self.cores * 100) - group_state.usage)
                if group_state.slowed_at is not None:
                    group_state.wanted += weight * (sum(threads[proc.pid][0] for proc in members) * 100 - group_state.wanted)
                if group_state.usage >= self.args.cpu:
                    group_state.hot_since = group_state.hot_since if group_state.hot_since is not None else now
                elif group_state.usage < self.args.cpu * 0.7:
                    group_state.hot_since, group_state.is_tried = None, False
            is_busy, is_calm = self.load >= self.args.cpu_high, self.load < self.args.cpu_high - 15
            # Once busy, the Mac stays busy until it is calm. A short dip must not restart the clock.
            if is_busy:
                self.busy_since = self.busy_since if self.busy_since is not None else now
            elif is_calm:
                self.busy_since = None
            self.calm_since = (self.calm_since if self.calm_since is not None else now) if is_calm else None
        self.seconds, self.parents, self.system, self.sampled_at, self.sampled_wall = seconds, parents, system, now, time.time()

    # ── deciding ─────────────────────────────────────────────────────────────
    def cycle(self, procs: list[psutil.Process], protected: set[int], now: float) -> None:
        self.measure(procs, now)
        self.follow_children(procs)
        # Children that live on after their group has ended, or was killed.
        left = {owner for owner in self.touched.values() if owner not in self.groups or self.groups[owner].slowed_at is None}
        if left:
            self.release(left)
        is_busy = self.busy_since is not None and now - self.busy_since >= BUSY_SEC
        front = front_app_pid() if any(group.slowed_at is not None for group in self.groups.values()) else None
        for pgid, group in self.groups.items():
            if group.slowed_at is None:
                continue
            is_calm = not group.is_lone and self.calm_since is not None and now - self.calm_since >= CALM_SEC * group.backoff
            # Whether a program that gets no CPU is still a hog, or needs only a little by now, shows
            # only at full speed. So it gets a try after a while.
            is_starved = group.hot_since is None and now - group.slowed_at >= self.args.cpu_kill_time * group.backoff
            if any(proc.pid == front for proc in group.rates):
                self.restore(pgid, group, "it is the app in front now")
                group.hot_since = now
            # On a busy Mac a slowed program hardly gets a core, however much it wants one. So low usage
            # alone does not say that it has calmed down. A Claude session is the exception: it would
            # stand still, and somebody is waiting for its answer.
            elif group.hot_since is None and (group.wanted < self.args.cpu * 0.7 or is_session(group)):
                self.restore(pgid, group, "it has calmed down")
            elif is_calm or is_starved:
                self.restore(pgid, group, "the Mac is calm" if is_calm else "to see whether it still needs that much")
                group.is_tried = not is_calm
                # Each time it has to be slowed again, it stays slow twice as long: otherwise a
                # build would swing between full speed and slow until it ends.
                group.backoff = min(group.backoff * 2, 32)
                group.hot_since = now
        if now < self.wait_until:
            return
        hot = sorted(((pgid, group) for pgid, group in self.groups.items() if group.hot_since is not None), key=lambda item: -item[1].usage)
        for pgid, group in hot:
            assert group.hot_since is not None
            hot_for = now - group.hot_since
            patience = self.args.cpu_time * (0.5 if group.usage >= self.cores * 50 else 1)
            if group.slowed_at is not None:
                # The time counts only while the Mac is busy: a job that was slowed down long ago must
                # not die at once because another program fills the CPU now.
                waiting_since = group.slowed_at if self.args.hunting_mode or self.busy_since is None else max(group.slowed_at, self.busy_since)
                if now - waiting_since >= self.args.cpu_kill_time and (is_busy or self.args.hunting_mode):
                    self.kill(pgid, group, protected, now)
                    return
            elif hot_for >= patience and (is_busy or hot_for >= self.args.cpu_time * LONE_FACTOR):
                # A hog again right after its try at full speed: slowing it down is not enough.
                is_doomed = group.is_tried and (is_busy or self.args.hunting_mode)
                if not (is_doomed and self.kill(pgid, group, protected, now)):
                    self.slow(pgid, group, protected, now, is_lone=not is_busy)
                return

    def targets(self, group: CpuGroup, protected: set[int]) -> list[psutil.Process]:
        """The members that may be touched, or none when they are not what uses the CPU."""
        front = front_app_pid()
        members = []
        for proc in group.rates:
            with contextlib.suppress(psutil.Error):
                if proc.pid == front:
                    return []
                if proc.pid in protected or is_exempt(proc, self.args):
                    continue
                if self.args.iterm_only and not is_descendant_of_iterm(proc):
                    continue
                members.append(proc)
        models = ai_model_pids(members)
        members = [proc for proc in members if proc.pid not in models]
        # Shares, not a limit: one slow reading must not start the whole wait again.
        return members if sum(group.rates[proc] for proc in members) * 2 >= sum(group.rates.values()) else []

    def describe(self, pgid: int, group: CpuGroup) -> str:
        top = max(group.rates, key=lambda proc: group.rates[proc])
        others = f" and {len(group.rates) - 1} more" if len(group.rates) > 1 else ""
        return f"{top.info['name']} (PID {top.pid}, group {pgid}){others} at {group.usage:.0f}% of a core, Mac {self.load:.0f}% busy"

    def slow(self, pgid: int, group: CpuGroup, protected: set[int], now: float, is_lone: bool) -> None:
        slowed = 0
        for proc in self.targets(group, protected):
            if self.args.dry_run:
                slowed += 1
                continue
            key = proc.pid, proc.info["create_time"]
            if key not in self.touched and is_slowed(proc.pid):
                continue  # somebody else did that, so it is not ours to undo
            with contextlib.suppress(OSError):
                os.setpriority(PRIO_DARWIN_PROCESS, proc.pid, PRIO_DARWIN_BG)
                if not self.touched:
                    self.slow_since = time.time()
                self.touched[key] = pgid
                slowed += 1
        if not slowed:  # protected, an AI model, or not ours to change: look again after another full wait
            group.hot_since = now
            return
        group.slowed_at, group.is_lone, group.is_tried, group.wanted = now, is_lone, False, group.usage
        self.wait_until = now + SMOOTH_SEC  # see what it changes before the next one
        log(f"{'[DRY RUN] Would slow' if self.args.dry_run else 'Slowed'} down {self.describe(pgid, group)}")
        self.save_state()

    def restore(self, pgid: int, group: CpuGroup, why: str) -> None:
        group.slowed_at = None
        if self.args.dry_run:
            return
        is_done = self.release({pgid})
        log(f"Back to full speed: group {pgid}, {why}{'' if is_done else '. A child of it may still be slow'}")

    def kill(self, pgid: int, group: CpuGroup, protected: set[int], now: float) -> bool:
        """End what may be killed in this group. False when that is nothing."""
        doomed = []
        for proc in self.targets(group, protected):
            with contextlib.suppress(psutil.Error, OSError):
                # These are slowed down at most: macOS itself, Claude sessions, what other programs live
                # in, and jobs that were started with nohup to run for long.
                if not (SYSTEM_PATHS.match(proc.exe()) or is_claude(proc) or is_keeper(proc) or ignores_hangup(proc.pid)):
                    doomed.append(proc)
        if group.slowed_at is not None:  # whatever comes of it, wait as long again
            group.slowed_at = now
        else:
            group.hot_since = now
        if not doomed:
            return False
        self.wait_until = now + BUSY_SEC
        text = self.describe(pgid, group)
        doomed.sort(key=lambda proc: proc.create_time(), reverse=True)  # children first
        if end_processes(doomed, "cpu", self.args):
            notify("CPU hog killed", f"{text} and slowing it down did not help.")
        return True

    # ── undoing ──────────────────────────────────────────────────────────────
    # Slow mode spreads by parentage: a child inherits it, also in a process group of its own, and
    # keeps it when the parent gets its speed back. So every process that got it from here is kept
    # in `touched`, with the group it belongs to.
    def follow_children(self, procs: list[psutil.Process]) -> None:
        if not self.touched:
            return
        owners = {pid: pgid for (pid, _), pgid in self.touched.items()}
        found = {}
        for proc in sorted(procs, key=lambda one: one.info["create_time"] or 0.0):  # parents first
            key = proc.pid, proc.info["create_time"]
            pgid = owners.get(proc.info["ppid"] or 0)
            if pgid is not None and key not in self.touched and is_slowed(proc.pid):
                found[key] = owners[proc.pid] = pgid
        alive = {(proc.pid, proc.info["create_time"]) for proc in procs}
        gone = self.touched.keys() - alive
        # A parent that ended before its child was seen. Look now: when the last known process is
        # gone, nothing else remembers that something is still slow.
        new = [proc for proc in procs if (proc.pid, proc.info["create_time"]) not in self.touched.keys() | found.keys() | self.not_ours]
        owner = next((self.touched[key] for key in gone), next(iter(self.touched.values())))
        lost = self.lost_children(new, self.slow_since)
        self.is_unsure = lost is None
        if lost is not None:
            found |= dict.fromkeys(lost, owner)
            self.not_ours = (self.not_ours | {(proc.pid, proc.info["create_time"]) for proc in new if proc.info["ppid"] == 1} - set(lost)) & alive
            # Forget an ended process only when it was gone in the last cycle too: a program that ends
            # while the processes are being listed is missing in the list, and so is the job it left.
            for key in gone & self.ending:
                del self.touched[key]
        self.ending = gone & self.touched.keys()
        self.touched |= found
        if found or gone:
            self.save_state()

    def release(self, owners: set[int] | None) -> bool:
        """Give these groups, or everything, their full speed back, and forget them.

        Speed comes first and the search for children second. The other way round, a child that is
        started between the two would inherit the slow mode and never be found. False when a child
        may still be slow: then nothing is forgotten, and cycle() or the next start tries again.
        """
        for _ in range(10):  # until a search finds nothing new: normally the first, or the second
            known = set(self.touched)
            self.full_speed([key for key, owner in self.touched.items() if owners is None or owner in owners])
            self.follow_children(list_processes())
            if self.touched.keys() <= known and (self.is_unsure or not self.ending):
                break
        else:
            return False
        if self.is_unsure:
            return False
        for key, owner in list(self.touched.items()):
            if owners is None or owner in owners:
                del self.touched[key]
        self.save_state()
        return True

    @staticmethod
    def full_speed(keys: Iterable[ProcKey]) -> None:
        for pid, started in keys:
            with contextlib.suppress(OSError, psutil.Error):
                if psutil.Process(pid).create_time() == started:
                    os.setpriority(PRIO_DARWIN_PROCESS, pid, 0)

    @staticmethod
    def lost_children(procs: Iterable[psutil.Process], since: float) -> list[ProcKey] | None:
        """Slow processes without a parent, started after `since`: their parent ended before they were seen.

        None when launchd does not answer, as on a Mac that is full: then it has to be asked again.
        """
        lost: dict[ProcKey, int] = {}
        for proc in procs:
            if proc.info["ppid"] == 1 and (proc.info["create_time"] or 0.0) >= since and is_slowed(proc.pid):
                with contextlib.suppress(psutil.Error):
                    lost[proc.pid, proc.info["create_time"]] = proc.uids().real
        if not lost:
            return []
        jobs, known = launchd_jobs(set(lost.values()))  # launchd runs some of its jobs slowly on purpose
        if set(lost.values()) - known:
            return None
        return [key for key in lost if key[0] not in jobs]

    def save_state(self) -> None:
        """Remember what is slowed, so that a crash of this tool does not leave it slow for good."""
        with contextlib.suppress(OSError):
            if self.touched:
                self.state_file.write_text(json.dumps({"since": self.slow_since, "processes": list(self.touched)}), encoding="utf-8")
            else:
                self.state_file.unlink(missing_ok=True)

    def restore_after_crash(self) -> None:
        if self.args.dry_run or not self.state_file.exists():
            return
        try:
            saved = json.loads(self.state_file.read_text(encoding="utf-8"))
            touched = [(int(pid), float(started)) for pid, started in saved["processes"]]
            since = float(saved["since"])
        except (OSError, ValueError, TypeError, KeyError) as e:
            log(f"Cannot read what was slowed down before the crash: {e}")
        else:
            self.full_speed(touched)
            lost = self.lost_children(list_processes(), since)
            if lost is None:
                log("launchd did not answer: a process may still be slow since the crash")
                return  # with the state file in place, for the next start
            self.full_speed(lost)
        with contextlib.suppress(OSError):
            self.state_file.unlink(missing_ok=True)

    def close(self) -> None:
        if not self.touched:
            return
        if self.release(None):
            log("Back to full speed: everything, the tool is stopping")
        else:  # the state file is still there
            log("A process may still be slow, because not all could be found. The next start looks for it")


def launchd_jobs(uids: set[int]) -> tuple[set[int], set[int]]:
    """PIDs that launchd started as jobs, and the users for which it could be asked."""

    def ask(*command: str) -> str:
        try:
            return subprocess.run(["launchctl", *command], capture_output=True, text=True, check=False, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            return ""

    pids = {int(line.split("\t")[0]) for line in ask("list").splitlines() if line.split("\t")[0].isdigit()}
    # The jobs of root have no domain of their own: for root, the list above holds them.
    known = {0} if pids and os.geteuid() == 0 else set()
    for uid in uids:
        jobs = {int(pid) for domain in ("gui", "user") for pid in re.findall(r"^\s+([1-9]\d*)\s+\S+\s+\S+\s*$", ask("print", f"{domain}/{uid}"), re.M)}
        if jobs:
            known.add(uid)
            pids |= jobs
    return pids, known


def session_is_running(env: dict[str, str], proc: psutil.Process) -> bool | None:
    """Whether the Claude session that started a process still runs. None when no session started it."""
    try:
        host = int(env["CLAUDE_PID"])
    except (KeyError, ValueError):
        session = env.get("CLAUDE_CODE_SESSION_ID")
        if not session:
            return None
        folder = Path(pwd.getpwuid(proc.uids().real).pw_dir) / ".claude" / "sessions"
        entries = list(folder.glob("*.json"))
        for entry in entries:
            if not entry.stem.isdigit() or not psutil.pid_exists(int(entry.stem)):
                continue
            try:
                saved = json.loads(entry.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return True  # half written, or not readable: it may be the session that is asked for
            if isinstance(saved, dict) and saved.get("sessionId") == session:
                return True
        return not entries  # without a register nothing can be said, so count it as running
    try:
        # A process that took over the PID of an ended session has started after its child.
        return psutil.Process(host).create_time() <= proc.create_time() + 2
    except psutil.NoSuchProcess:
        return False


class StrayGuard:
    """Ends processes that were left behind, and parents that pile up zombies."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.next_check = 0.0
        self.first_seen: dict[ProcKey, float] = {}
        self.zombies_since: dict[ProcKey, float] = {}
        self.told: set[ProcKey] = set()
        self.asked: dict[ProcKey, float] = {}

    def cycle(self, procs: list[psutil.Process], protected: set[int], now: float) -> None:
        if now < self.next_check:
            return
        self.next_check = now + STRAY_CHECK_SEC
        self.check_zombies(procs, protected, now)
        if not self.args.iterm_only:  # a stray has no parents, so no terminal either
            self.check_strays(procs, protected, now)

    # ── strays ───────────────────────────────────────────────────────────────
    def patience(self, proc: psutil.Process) -> tuple[str, int] | None:
        """Why a process without a parent is a stray, and how long to wait. None when it is not one."""
        argv = proc.cmdline()
        program = argv[0] if argv else ""
        path = proc.exe()
        if proc.terminal() or (APP_PATHS.match(path) and not TOOLCHAIN_PATHS.match(path)):
            return None
        if is_keeper(proc) or is_claude(proc) or ignores_hangup(proc.pid):
            return None
        is_running = session_is_running(proc.environ(), proc)
        if is_running:
            return None
        if is_running is False:
            return "claude-leftover", CLAUDE_STRAY_SEC
        is_node = is_node_family(program)
        return ("node-stray", NODE_STRAY_SEC) if is_node else None

    def is_in_use(self, tree: list[psutil.Process], protected: set[int]) -> bool:
        """A server, an AI model, a protected process or a live Claude session keeps the whole tree."""
        for proc in tree:
            if proc.pid in protected or is_exempt(proc, self.args) or is_claude(proc) or is_keeper(proc) or ignores_hangup(proc.pid):
                return True
            if any(conn.status == psutil.CONN_LISTEN for conn in proc.net_connections(kind="inet")):
                return True
            if any(conn.laddr for conn in proc.net_connections(kind="unix")):  # bound to a path: a server too
                return True
        return bool(ai_model_pids(tree))

    def check_strays(self, procs: list[psutil.Process], protected: set[int], now: float) -> None:
        orphans = [proc for proc in procs if proc.info["ppid"] == 1 and proc.info["status"] != psutil.STATUS_ZOMBIE]
        users: dict[psutil.Process, int] = {}
        for proc in orphans:
            with contextlib.suppress(psutil.Error):
                if proc.uids().real >= 500 and (os.geteuid() == 0 or proc.uids().real == os.getuid()):
                    users[proc] = proc.uids().real
        jobs, known = launchd_jobs(set(users.values()))
        seen: dict[ProcKey, float] = {}
        for proc, uid in users.items():
            if uid not in known or proc.pid in jobs:
                continue
            try:
                why = self.patience(proc)
                if why is None:
                    continue
                reason, patience = why
                key = key_of(proc)
                seen[key] = self.first_seen.get(key, now)
                if now - seen[key] < patience:
                    continue
                tree = with_descendants(proc)
                if self.is_in_use(tree, protected):
                    continue
                end_processes(tree, reason, self.args)
                seen[key] = now
            except (psutil.Error, OSError, KeyError):  # what cannot be read is not judged
                continue
        self.first_seen = seen

    # ── zombies ──────────────────────────────────────────────────────────────
    def check_zombies(self, procs: list[psutil.Process], protected: set[int], now: float) -> None:
        """A zombie holds no memory and cannot be killed: it goes when its parent collects it, or ends."""
        counts = Counter(proc.info["ppid"] for proc in procs if proc.info["status"] == psutil.STATUS_ZOMBIE)
        since: dict[ProcKey, float] = {}
        for pid, count in counts.items():
            if pid <= 1:
                continue
            with contextlib.suppress(psutil.Error, OSError):
                parent = psutil.Process(pid)
                key = key_of(parent)
                since[key] = self.zombies_since.get(key, now)
                if now - since[key] < ZOMBIE_SEC:
                    continue
                if key not in self.told:
                    self.told.add(key)
                    log(f"{count} zombie(s) left by PID {pid} ({parent.name()}) for {ZOMBIE_SEC // 60} minutes")
                if self.args.iterm_only and not is_descendant_of_iterm(parent):
                    continue
                if count < self.args.zombies or pid in protected or is_exempt(parent, self.args) or is_claude(parent) or SYSTEM_PATHS.match(parent.exe()):
                    continue
                if key not in self.asked:
                    self.asked[key] = now
                    if not self.args.dry_run:
                        parent.send_signal(signal.SIGCHLD)
                elif now - self.asked[key] >= 60:
                    end_processes([parent], "zombies", self.args)
        self.zombies_since = since
        self.told &= since.keys()
        self.asked = {key: at for key, at in self.asked.items() if key in since}


# ───────────────────────────── Main monitor  ────────────────────────────────
def monitor(args: argparse.Namespace) -> None:
    # Display version information
    print(f"Process Killer v{__version__}")
    print("─" * 40)

    # Detect system and optimize parameters
    sys_info = SystemInfo.detect()
    sys_info.optimize_params(args)

    # Initialize dynamic parameters
    dyn_params = DynamicParams.from_args(args)

    mode = "hunting" if hasattr(args, "hunting_mode") and args.hunting_mode else "protection"
    log(f"Process Killer v{__version__} - Started in {mode} mode (slope={args.slope}MB/min, growth={args.growth}MB, interval={args.interval}s)")
    if not hasattr(args, "hunting_mode") or not args.hunting_mode:
        leak_threshold = getattr(args, "leak_threshold", DEF_LEAK_THRESHOLD_PCT)
        log(f"Protection mode enabled: will only kill leaks when RAM ≥ {leak_threshold}%")
    if hasattr(args, "docker") and args.docker:
        log("Docker container monitoring enabled")

    if os.geteuid() == 0:
        with contextlib.suppress(OSError):
            os.nice(-10)  # stay able to act on a Mac that is full
    cpu_guard = None if args.no_cpu_guard else CpuGuard(args)
    stray_guard = None if args.no_stray_guard else StrayGuard(args)
    try:
        monitor_loop(args, sys_info, dyn_params, cpu_guard, stray_guard)
    finally:
        if cpu_guard:
            cpu_guard.close()


def monitor_loop(args: argparse.Namespace, sys_info: SystemInfo, dyn_params: DynamicParams, cpu_guard: CpuGuard | None, stray_guard: StrayGuard | None) -> None:
    while True:
        now = time.time()
        vm = psutil.virtual_memory()

        # Looked up again in each cycle: a parent can exit and its PID can go to another process.
        protected_pids = own_process_tree()

        # Dynamically adjust parameters based on pressure
        dyn_params.adjust_for_pressure(vm.percent)

        # Monitor Docker containers if enabled
        if hasattr(args, "docker") and args.docker:
            monitor_docker_containers(args, dyn_params, sys_info)

        listed_pids: set[int] = set()
        listed: list[psutil.Process] = []
        for proc in list_processes():
            listed_pids.add(proc.pid)
            try:
                listed.append(proc)
                if proc.pid in protected_pids:
                    continue
                name = proc.info["name"] or ""
                if is_exempt(proc, args):
                    continue
                if hasattr(args, "iterm_only") and args.iterm_only and not is_descendant_of_iterm(proc):
                    continue

                pid = proc.pid
                memory_info = proc.info.get("memory_info")
                if not memory_info:
                    continue
                rss = memory_info.rss
                create_time = proc.info.get("create_time", now)
                if now - create_time < args.grace:
                    continue  # warm-up grace

                trk = ProcessTable[pid]
                if trk.started not in (None, create_time):  # a new process with the PID of one that has ended
                    del ProcessTable[pid]
                    trk = ProcessTable[pid]
                trk.started = create_time
                trk.add(rss)

                if trk.exempt_until > now:
                    continue  # in cooldown

                # Calculate and store growth rate for predictive analysis
                if trk.full:
                    slope, growth = window_stats(trk.rss_hist)
                    trk.growth_rate = slope

                if is_leaking(trk, dyn_params.current_slope, dyn_params.current_growth):
                    trk.suspect_runs += 1
                    if trk.suspect_runs >= dyn_params.current_confirmations:
                        if ai_model_pids([proc]):
                            # Loading a model grows by gigabytes in seconds, like the worst leak.
                            log(f"Not a leak: PID {pid} ({name}) runs an AI model")
                            trk.reset()
                            trk.exempt_until = now + args.cool
                            continue
                        # Predictive check: will this process likely crash the system?
                        if is_critical_threat(trk, vm.percent, sys_info):
                            kill_process(
                                proc,
                                "critical-leak",
                                slope_mb_min=trk.growth_rate * 60 / 1024 / 1024,
                                args=args,
                            )
                            ProcessTable.pop(pid, None)
                            continue
                        elif should_kill_leak(args):
                            kill_process(
                                proc,
                                "leak",
                                slope_mb_min=trk.growth_rate * 60 / 1024 / 1024,
                                args=args,
                            )
                            ProcessTable.pop(pid, None)
                            continue
                        else:
                            # Log that we detected but didn't kill
                            rss_mb = rss / 1024 / 1024
                            log(f"Leak detected but not killed (protection mode, RAM {vm.percent:.1f}%): PID {pid} ({name}) rss={rss_mb:.1f}MB slope≈{trk.growth_rate * 60 / 1024 / 1024:.1f}MB/min")
                else:
                    if trk.suspect_runs:
                        trk.exempt_until = now + args.cool
                    trk.reset()

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                ProcessTable.pop(proc.pid, None)

        # Forget processes that have exited, so a later process that gets the same PID
        # does not inherit their memory samples.
        for pid in ProcessTable.keys() - listed_pids:
            del ProcessTable[pid]

        pressure_relief(args, dyn_params.current_slope)
        if cpu_guard:
            cpu_guard.cycle(listed, protected_pids, time.monotonic())
        if stray_guard:
            stray_guard.cycle(listed, protected_pids, time.monotonic())
        time.sleep(args.interval)


def monitor_docker_containers(args: argparse.Namespace, dyn_params: DynamicParams, sys_info: SystemInfo) -> None:
    """Monitor Docker containers for memory leaks."""
    container_stats = get_docker_container_stats()

    for container_id, stats in container_stats.items():
        memory_bytes = stats["memory_usage_bytes"]
        container_name = stats["name"]

        if container_name in args.exempt:
            continue

        # Track container memory
        trk = DockerContainers[container_id]
        trk.add(memory_bytes)

        if trk.exempt_until > time.time():
            continue  # in cooldown

        if trk.full:
            slope, growth = window_stats(trk.rss_hist)
            trk.growth_rate = slope

            if is_leaking(trk, dyn_params.current_slope, dyn_params.current_growth):
                trk.suspect_runs += 1
                if trk.suspect_runs >= dyn_params.current_confirmations:
                    # Check if we should kill based on mode and system state
                    vm = psutil.virtual_memory()
                    if is_critical_threat(trk, vm.percent, sys_info):
                        kill_docker_container(container_id, container_name, "critical-leak", args)
                        DockerContainers.pop(container_id, None)
                    elif should_kill_leak(args):
                        kill_docker_container(container_id, container_name, "leak", args)
                        DockerContainers.pop(container_id, None)
                    else:
                        log(f"Docker container leak detected but not killed (protection mode, RAM {vm.percent:.1f}%): {container_name} ({container_id}) memory={memory_bytes / 1024 / 1024:.1f}MB")
            else:
                if trk.suspect_runs:
                    trk.exempt_until = time.time() + args.cool
                trk.reset()

    # Clean up containers that no longer exist
    active_containers = set(container_stats.keys())
    for container_id in list(DockerContainers.keys()):
        if container_id not in active_containers:
            DockerContainers.pop(container_id, None)


# ─────────────────────────── Launch-daemon helpers ──────────────────────────
def require_root() -> None:
    """Exit if not running as root."""
    if os.geteuid() != 0:
        sys.exit("This command must be run with sudo/root privileges.")


def is_daemon_installed() -> bool:
    """Check if the daemon plist file exists."""
    return Path(DAEMON_PLIST_PATH).exists()


def daemon_pid() -> int | None:
    """PID of the daemon, 0 when launchd has it loaded but no process runs, None when it is not loaded."""
    result = subprocess.run(["launchctl", "list", "com.memoryleakkiller.monitor"], capture_output=True, text=True, check=False, timeout=10)
    if result.returncode != 0:
        return None
    match = re.search(r'"PID" = (\d+);', result.stdout)
    return int(match.group(1)) if match else 0


def start_daemon_service() -> str | None:
    """Start the daemon. Returns None once it has stayed up for two seconds, or the error text."""
    error = ""
    for command in (["bootstrap", "system", DAEMON_PLIST_PATH], ["load", DAEMON_PLIST_PATH]):
        # The legacy command can exit with 0 after a failure, so look at the daemon itself.
        result = subprocess.run(["launchctl", *command], capture_output=True, text=True, check=False, timeout=10)
        error = result.stderr.strip() or error
        time.sleep(1)
        pid = daemon_pid()
        time.sleep(2)
        if pid and daemon_pid() == pid:
            return None
        if pid is not None:
            return f"it exits right after its start, see {LOG_FILE}"
    return error or "Unknown error"


def stop_daemon_service() -> str | None:
    """Stop and unload the daemon. Returns None, or the error text."""
    error = ""
    for command in (["bootout", "system", DAEMON_PLIST_PATH], ["unload", DAEMON_PLIST_PATH]):
        result = subprocess.run(["launchctl", *command], capture_output=True, text=True, check=False, timeout=10)
        error = result.stderr.strip() or error
        for _ in range(10):  # launchd may need a few seconds
            if daemon_pid() is None:
                return None
            time.sleep(0.5)
    return error or "Unknown error"


def daemon_arguments(args: argparse.Namespace) -> list[str]:
    """Rebuild the command line for the daemon: every option that differs from its default."""
    parser = build_parser()
    skip = {"install_daemon", "uninstall_daemon", "start", "stop", "protection_mode"}  # protection mode is the default
    result: list[str] = []
    for name, value in vars(args).items():
        if name in skip or value == parser.get_default(name):
            continue
        flag = "--" + name.replace("_", "-")
        if isinstance(value, list):
            result += [part for item in value for part in (flag, str(item))]
        else:
            result += [flag] if value is True else [flag, str(value)]
    return result


def install_daemon(args: argparse.Namespace) -> None:
    require_root()

    # Check if already installed
    if is_daemon_installed():
        print("Daemon is already installed.")
        print("Use --start to start it, or --uninstall-daemon first to reinstall.")
        return

    # Validate Python executable exists
    if not Path(sys.executable).exists():
        sys.exit(f"Python executable not found: {sys.executable}")
    if not Path(__file__).exists():
        sys.exit(f"Script file not found: {__file__}")

    # launchd runs the daemon with a minimal environment. Without HOME, root would write the log
    # to /var/root instead of the log file named below. Without PATH, it may not find docker.
    environment = {"HOME": str(Path.home())}
    docker = shutil.which("docker") if args.docker else None
    if docker:
        environment["PATH"] = f"/usr/bin:/bin:/usr/sbin:/sbin:{Path(docker).parent}"
        # Keep the choice of Docker engine. Only these names: every user can read the file, and other
        # DOCKER_ variables can hold passwords. The config folder defaults to a path below HOME.
        engine = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")
        environment.update({name: os.environ[name] for name in engine if name in os.environ})
    plist = {
        "Label": "com.memoryleakkiller.monitor",
        "ProgramArguments": [os.path.abspath(sys.executable), os.path.abspath(__file__), *daemon_arguments(args)],
        "EnvironmentVariables": environment,
        "RunAtLoad": True,
        "ProcessType": "Interactive",  # without the CPU limits of a background job: it has to work when the Mac is full
        "KeepAlive": True,
        "StandardOutPath": str(LOG_FILE),
        "StandardErrorPath": str(LOG_FILE),
    }
    Path(DAEMON_PLIST_PATH).write_bytes(plistlib.dumps(plist))
    os.chmod(DAEMON_PLIST_PATH, 0o644)

    error = start_daemon_service()
    if error:
        log(f"Daemon install failed: {error}")
        print(f"Warning: Daemon installed but failed to start: {error}")
        print("The daemon will start automatically on next boot.")
    else:
        log("Daemon installed and started")
        print("Launch-daemon installed and started.")


def uninstall_daemon() -> None:
    require_root()

    if not is_daemon_installed():
        print("Daemon is not installed.")
        return

    # Keep the plist when the daemon does not stop: without it, --stop cannot reach the daemon.
    if daemon_pid() is not None:
        error = stop_daemon_service()
        if error:
            log(f"Daemon removal failed: {error}")
            sys.exit(f"Error: the daemon is still running, so it was not removed: {error}")
    Path(DAEMON_PLIST_PATH).unlink(missing_ok=True)
    log("Daemon removed")
    print("Launch-daemon removed.")


def daemon_ctl(action: str) -> None:
    """Start or stop the daemon."""
    require_root()

    if not is_daemon_installed():
        print("Error: Daemon is not installed.")
        print("Run with --install-daemon first to install it.")
        sys.exit(1)

    start = action == "load"
    pid = daemon_pid()
    if start and pid:
        print("Daemon is already running.")
        return
    if not start and pid is None:
        print("Daemon is not running.")
        return
    error = start_daemon_service() if start else stop_daemon_service()
    if error:
        print(f"Failed to {'start' if start else 'stop'} daemon: {error}")
        sys.exit(1)
    print("Daemon started." if start else "Daemon stopped.")


# ────────────────────────────  CLI / argparse  ──────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    epilog = """
MEMORY LEAK DETECTION:
A process is considered a *leak* when its RSS fits an upward line whose
slope is ≥ --slope MB/min AND whose net growth is ≥ --growth MB within the
sliding window of --history samples. It must satisfy this in --conf
consecutive windows to be killed.

OPERATION MODES:
- Protection Mode (default): Only kills memory leaks when system RAM ≥ --leak-threshold %
- Hunting Mode: Aggressively kills ALL detected memory leaks regardless of available RAM

MEMORY PRESSURE RELIEF:
When total RAM exceeds --high %, the script ranks all non-whitelisted processes
by a heuristic score (confirmed leak, growth slope, age, child count, size) and
terminates the worst until RAM falls below --low %.

ADAPTIVE BEHAVIOR:
- Parameters auto-adjust based on system configuration (RAM size, CPU count)
- Dynamic tightening under memory pressure for faster leak detection
- Predictive killing of processes that would crash the system before next check

NOTIFICATIONS:
Native macOS notifications fire when the same (name, parent_name) pair has
been killed ≥ --notify-threshold times within --notify-window seconds.

EXAMPLES:
  # Default protection mode (safe for production)
  sudo ./process_killer.py

  # Aggressive leak hunting (for development)
  sudo ./process_killer.py --hunting-mode --slope 10 --growth 20

  # Custom thresholds for sensitive systems
  sudo ./process_killer.py --high 80 --low 70 --leak-threshold 75

  # Monitor only terminal-spawned processes
  sudo ./process_killer.py --iterm-only --hunting-mode

  # Include Docker container monitoring
  sudo ./process_killer.py --docker --hunting-mode
"""
    p = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Kill persistent memory leakers and relieve RAM pressure.",
        epilog=epilog,
    )

    # Version flag
    p.add_argument("--version", action="version", version=f"Process Killer v{__version__}")

    mg = p.add_mutually_exclusive_group()
    mg.add_argument("--install-daemon", action="store_true", help="Install as LaunchDaemon (runs at boot)")
    mg.add_argument("--uninstall-daemon", action="store_true", help="Remove the LaunchDaemon")
    mg.add_argument("--start", action="store_true", help="Start the daemon")
    mg.add_argument("--stop", action="store_true", help="Stop the daemon")

    # Leak-detector knobs
    p.add_argument(
        "--interval",
        type=int,
        default=DEF_SAMPLE_INT,
        help=f"Sampling interval in seconds. Lower = more responsive but higher CPU. Auto-adjusted based on system specs. (default: {DEF_SAMPLE_INT})",
    )
    p.add_argument(
        "--history",
        type=int,
        default=DEF_HISTORY_LEN,
        help=f"Number of samples in regression window. More = smoother detection but slower response. (default: {DEF_HISTORY_LEN})",
    )
    p.add_argument(
        "--growth",
        type=int,
        default=DEF_GROW_MB,
        help=f"Minimum net memory growth (MB) within window to consider a leak. Auto-adjusted for system RAM. (default: {DEF_GROW_MB})",
    )
    p.add_argument(
        "--slope",
        type=int,
        default=DEF_SLOPE_MB_MIN,
        help=f"Minimum growth rate (MB/min) to consider a leak. Lower = catch slow leaks. Auto-adjusted under pressure. (default: {DEF_SLOPE_MB_MIN})",
    )
    p.add_argument(
        "--conf",
        type=int,
        default=DEF_CONFIRMATIONS,
        help=f"Consecutive bad windows needed before killing. Higher = fewer false positives. Auto-reduced under pressure. (default: {DEF_CONFIRMATIONS})",
    )
    p.add_argument(
        "--grace",
        type=int,
        default=DEF_GRACE_SEC,
        help=f"Seconds to ignore new processes (initialization period). (default: {DEF_GRACE_SEC})",
    )
    p.add_argument(
        "--cool",
        type=int,
        default=DEF_COOLDOWN_SEC,
        help=f"Cooldown seconds after a process plateaus (stops growing). (default: {DEF_COOLDOWN_SEC})",
    )

    # Pressure-relief knobs
    p.add_argument(
        "--high",
        type=int,
        default=DEF_HIGH_PCT,
        help=f"RAM percentage to trigger emergency pressure relief. Auto-adjusted for small systems. (default: {DEF_HIGH_PCT})",
    )
    p.add_argument(
        "--low",
        type=int,
        default=DEF_LOW_PCT,
        help=f"RAM percentage to stop pressure relief (hysteresis). Must be < --high. (default: {DEF_LOW_PCT})",
    )
    p.add_argument(
        "--recent",
        type=int,
        default=DEF_RECENT_SEC,
        help=f"Seconds to consider a process 'young' (more suspicious). (default: {DEF_RECENT_SEC})",
    )
    p.add_argument(
        "--child-wt",
        type=float,
        default=DEF_CHILD_WEIGHT,
        help=f"Suspicion score multiplier per child process. (default: {DEF_CHILD_WEIGHT})",
    )

    # Notification & scope
    p.add_argument(
        "--notify-threshold",
        type=int,
        default=DEF_NOTIFY_THRESHOLD,
        help=f"Number of kills of same process before user notification. (default: {DEF_NOTIFY_THRESHOLD})",
    )
    p.add_argument(
        "--notify-window",
        type=int,
        default=DEF_NOTIFY_WINDOW_SEC,
        help=f"Time window (seconds) for counting repeated kills. (default: {DEF_NOTIFY_WINDOW_SEC})",
    )
    p.add_argument(
        "--iterm-only",
        action="store_true",
        help="Only monitor processes spawned from iTerm2. Useful for safely testing in development without affecting system processes.",
    )
    p.add_argument(
        "--docker",
        action="store_true",
        help="Enable Docker container monitoring. Tracks and kills containers with memory leaks. Requires Docker CLI to be installed.",
    )

    # CPU hogs, strays and zombies
    p.add_argument("--cpu", type=int, default=90, help="CPU usage, in percent of one core, from which a process group counts as a hog. (default: 90)")
    p.add_argument("--cpu-time", type=int, default=120, help="Seconds a hog may keep the Mac busy before it is slowed down. Half of that when it uses half of all cores, five times that when the Mac is not busy. (default: 120)")
    p.add_argument("--cpu-kill-time", type=int, default=180, help="Seconds after slowing it down until a hog is killed, if the Mac is still busy, or in hunting mode. (default: 180)")
    p.add_argument("--cpu-high", type=int, default=85, help="CPU usage of the whole Mac, in percent, from which it counts as busy. (default: 85)")
    p.add_argument("--zombies", type=int, default=50, help="Number of zombies from which the parent that left them is killed. (default: 50)")
    p.add_argument("--exempt", action="append", default=[], metavar="NAME", help="Never touch processes with this program or script name, or the container with this name. Can be repeated. AI model runtimes are recognised by themselves.")
    p.add_argument("--no-cpu-guard", action="store_true", help="Do not slow down or kill CPU hogs")
    p.add_argument("--no-stray-guard", action="store_true", help="Do not kill stray processes and parents of zombies")
    p.add_argument("--dry-run", action="store_true", help="Only write to the log what would be done. Nothing is killed or slowed down")

    # Operation modes
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--protection-mode",
        action="store_true",
        default=True,
        help="Only kill leaks when RAM is high (default)",
    )
    mode_group.add_argument(
        "--hunting-mode",
        action="store_true",
        help="Kill all detected leaks regardless of RAM usage",
    )
    p.add_argument(
        "--leak-threshold",
        type=int,
        default=DEF_LEAK_THRESHOLD_PCT,
        help=f"Minimum RAM percentage to start killing leaks in protection mode. Ignored in hunting mode. (default: {DEF_LEAK_THRESHOLD_PCT})",
    )

    return p


# ───────────────────────────── entry-point ──────────────────────────────────
def main() -> None:
    args = build_parser().parse_args()

    # Set mode flags properly (protection mode is default)
    if not hasattr(args, "hunting_mode") or not args.hunting_mode:
        args.protection_mode = True
        args.hunting_mode = False

    # Check Docker availability if --docker is specified
    if hasattr(args, "docker") and args.docker:
        try:
            result = subprocess.run(["docker", "--version"], capture_output=True, check=False, timeout=5)
            if result.returncode != 0:
                sys.exit("Error: Docker is not installed or not in PATH. Please install Docker to use --docker option.")
        except FileNotFoundError:
            sys.exit("Error: Docker command not found. Please install Docker to use --docker option.")

    # Validate arguments
    if not 0 < args.low < args.high <= 100:
        sys.exit(f"Error: --high ({args.high}) must be greater than --low ({args.low}), and both must be from 1 to 100")
    if args.interval < 1:
        sys.exit("Error: --interval must be at least 1 second")
    if args.history < 2:
        sys.exit("Error: --history must be at least 2 samples")
    if args.slope < 0 or args.growth < 0:
        sys.exit("Error: --slope and --growth must be non-negative")
    if not 50 <= args.cpu_high <= 100:
        sys.exit("Error: --cpu-high must be from 50 to 100")
    for name, minimum in {"conf": 1, "recent": 1, "grace": 0, "cool": 0, "child_wt": 0, "notify_threshold": 1, "notify_window": 1, "cpu": 10, "cpu_time": 10, "cpu_kill_time": 30, "zombies": 1}.items():
        if getattr(args, name) < minimum:
            sys.exit(f"Error: --{name.replace('_', '-')} must be at least {minimum}")
    if hasattr(args, "leak_threshold") and (args.leak_threshold < 0 or args.leak_threshold > 100):
        sys.exit("Error: --leak-threshold must be between 0 and 100")

    # Trackers are created on first use, so the window length has to go into the factories.
    def new_tracker() -> ProcTracker:
        return ProcTracker(rss_hist=deque(maxlen=args.history))

    ProcessTable.default_factory = new_tracker
    DockerContainers.default_factory = new_tracker

    if args.install_daemon:
        install_daemon(args)
    elif args.uninstall_daemon:
        uninstall_daemon()
    elif args.start:
        daemon_ctl("load")
    elif args.stop:
        daemon_ctl("unload")
    else:
        # launchd stops the daemon with SIGTERM. Leave through the normal way out, so that
        # everything that was slowed down gets its full speed back.
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            monitor(args)
        except KeyboardInterrupt:
            print("\nMonitoring stopped.")
            log("Monitoring stopped by user.")


if __name__ == "__main__":
    main()
