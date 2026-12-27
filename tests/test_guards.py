"""Tests for the CPU, stray and zombie guards.

The guards are shown only processes started here, so nothing else can be slowed down or killed.
"""

from __future__ import annotations

import argparse
import mmap
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psutil
import pytest

import process_killer as pk

ATTRS = pk.LISTED
READY = "print('ready', flush=True)\n"
SPIN = READY + "while True: pass"
SLEEP = READY + "import time\ntime.sleep(60)"
UID = os.getuid()

pytestmark = pytest.mark.skipif(UID == 0, reason="must not run as root")


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pk, "LOG_FILE", tmp_path / "log.txt")
    monkeypatch.setattr(pk, "notify", lambda title, message: None)
    monkeypatch.setattr(pk, "front_app_pid", lambda: None)
    monkeypatch.setattr(pk, "launchd_jobs", lambda uids: (set(), set(uids)))
    monkeypatch.setattr(pk.SystemInfo, "optimize_params", lambda self, args: None)
    pk.AiModels.clear()


@pytest.fixture
def spawn() -> Iterator[Callable[..., subprocess.Popen[str]]]:
    children: list[subprocess.Popen[str]] = []

    def start(code: str, *argv: str, **kwargs: Any) -> subprocess.Popen[str]:
        child = subprocess.Popen([sys.executable, "-c", code, *argv], stdout=subprocess.PIPE, text=True, start_new_session=True, **kwargs)
        assert child.stdout and child.stdout.readline().strip() == "ready"
        children.append(child)
        return child

    yield start
    for child in children:
        child.kill()
        child.wait()


@pytest.fixture
def orphan() -> Iterator[Callable[..., psutil.Process]]:
    """Starts a process whose parent has exited, as a finished command leaves it behind."""
    left: list[psutil.Process] = []

    def start(code: str = SLEEP, name: str = "", prefix: tuple[str, ...] = (), **env: str) -> psutil.Process:
        argv = [*prefix, name or sys.executable, "-c", code] if not prefix else [*prefix, sys.executable, "-c", code]
        launcher = f"import subprocess\np = subprocess.Popen({argv!r}, executable={None if prefix else sys.executable!r}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)\np.stdout.readline()\nprint(p.pid)"
        clean = {key: value for key, value in os.environ.items() if not key.startswith("CLAUDE")}
        if name:
            clean["PYTHONHOME"] = sys.base_prefix  # Python cannot find its library under a foreign name
        done = subprocess.run([sys.executable, "-c", launcher], capture_output=True, text=True, check=True, env=clean | env)
        proc = psutil.Process(int(done.stdout))
        left.append(proc)
        assert proc.ppid() == 1
        return proc

    yield start
    for proc in left:
        for one in [*proc.children(recursive=True), proc] if proc.is_running() else []:
            one.kill()


def options(*argv: str) -> argparse.Namespace:
    return pk.build_parser().parse_args(argv)


def snapshot(*pids: int) -> list[psutil.Process]:
    return [proc for proc in psutil.process_iter(ATTRS) if proc.pid in pids]


def log_text() -> str:
    return pk.LOG_FILE.read_text(encoding="utf-8") if pk.LOG_FILE.exists() else ""


def is_alive(proc: psutil.Process) -> bool:
    return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE


# ── CPU: measuring, with a real hog ──────────────────────────────────────────
def run_cpu_guard(args: argparse.Namespace, monkeypatch: pytest.MonkeyPatch, *pids: int, seconds: float = 3.0, protected: set[int] | None = None, busy: bool = True) -> tuple[pk.CpuGuard, list[tuple[int, int]]]:
    """Run the guard for a few real seconds, on a Mac that claims to be busy, with short waiting times."""
    calls: list[tuple[int, int]] = []
    real, started = os.setpriority, time.monotonic()
    monkeypatch.setattr(pk.os, "setpriority", lambda which, pid, value: (calls.append((pid, value)), real(which, pid, value))[1])
    monkeypatch.setattr(pk.psutil, "cpu_times", lambda: _times(100 * (time.monotonic() - started), 0.0 if busy else 100 * (time.monotonic() - started)))
    monkeypatch.setattr(pk, "SMOOTH_SEC", 0.2)
    monkeypatch.setattr(pk, "BUSY_SEC", 0.2)
    args.cpu_time, args.cpu_kill_time = 1, 1 if args.cpu_kill_time == 180 else args.cpu_kill_time
    guard = pk.CpuGuard(args)
    while time.monotonic() - started < seconds and all(psutil.pid_exists(pid) for pid in pids):
        guard.cycle(snapshot(*pids), protected or set(), time.monotonic())
        time.sleep(0.2)
    return guard, calls


class _Times(tuple[float, float]):
    @property
    def idle(self) -> float:
        return self[1]


def _times(busy: float, idle: float) -> Any:
    return _Times((busy, idle))


def test_real_hog_is_slowed_then_killed(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    hog = spawn(SPIN)
    _, calls = run_cpu_guard(options(), monkeypatch, hog.pid, seconds=15)
    assert calls[0] == (hog.pid, pk.PRIO_DARWIN_BG)
    assert "Slowed down" in log_text() and f"Killed PID {hog.pid}" in log_text() and "reason=cpu" in log_text()
    assert log_text().index("Slowed down") < log_text().index("Killed")


def test_group_of_small_processes_counts_as_one_hog(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Three processes that each stay below the limit, as in a build, but not together."""
    nap = "import time\n" + "while True:\n    end = time.time() + 0.05\n    while time.time() < end: pass\n    time.sleep(0.05)"
    boss = spawn(f"import subprocess, sys\nkids = [subprocess.Popen([sys.executable, '-c', {nap!r}]) for _ in range(3)]\nprint('ready', flush=True)\nkids[0].wait()")
    pids = [boss.pid, *(kid.pid for kid in psutil.Process(boss.pid).children())]
    _, calls = run_cpu_guard(options("--cpu-kill-time", "999"), monkeypatch, *pids, seconds=3)
    assert {pid for pid, value in calls if value == pk.PRIO_DARWIN_BG} == set(pids)
    for pid in pids:
        os.kill(pid, signal.SIGKILL)


def test_group_is_spared_when_a_protected_member_uses_the_cpu(spawn: Any) -> None:
    hog, other = snapshot(spawn(SLEEP).pid)[0], snapshot(spawn(SLEEP).pid)[0]
    guard = pk.CpuGuard(options())
    group = pk.CpuGroup(rates={hog: 90.0, other: 10.0})
    assert guard.targets(group, {hog.pid}) == []
    assert guard.targets(group, {other.pid}) == [hog]


def test_build_of_very_short_jobs_is_seen_through_its_parent(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    build = spawn("import subprocess, sys\nprint('ready', flush=True)\nwhile True: subprocess.run([sys.executable, '-S', '-c', 'for i in range(1500000): pass'])")
    own = psutil.Process(build.pid).cpu_times()
    _, calls = run_cpu_guard(options("--cpu-kill-time", "999", "--cpu", "50"), monkeypatch, build.pid, seconds=4)
    after = psutil.Process(build.pid).cpu_times()
    assert (after.user + after.system) - (own.user + own.system) < 1, "the work is in the children"
    assert (build.pid, pk.PRIO_DARWIN_BG) in calls


def test_time_of_a_child_is_counted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """A child runs for two samples, then its parent collects it, together with all its time."""
    finished = {1001: 0.0}
    monkeypatch.setattr(pk, "finished_children_seconds", lambda pid: finished.get(pid, 0.0))
    monkeypatch.setattr(pk.os, "getpgid", lambda pid: 1001)

    class Fake:
        def __init__(self, pid: int, ppid: int, spent: float) -> None:
            self.pid = pid
            self.info = {"ppid": ppid, "create_time": 1.0, "cpu_times": SimpleNamespace(user=spent, system=0.0)}

    fake: Any = Fake

    guard, seen = pk.CpuGuard(options()), []
    for now, parent, child in ((0.0, 0.0, 0.0), (10.0, 0.0, 10.0), (20.0, 0.0, None)):
        if child is None:
            finished[1001] = 15.0
        guard.measure([fake(1001, 1, parent), *([fake(1002, 1001, child)] if child is not None else [])], now)
        seen.append(round(sum(guard.groups[1001].rates.values())) if guard.groups else 0)
    assert seen == [0, 100, 50]


@pytest.mark.parametrize("why", ["idle", "exempt", "protected", "front", "ai-name", "ai-file", "dry-run"])
def test_hog_that_must_not_be_touched(why: str, spawn: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    code, args, protected = SPIN, options(), set()
    if why == "idle":
        code = SLEEP
    if why == "ai-name":
        script = tmp_path / "mlx_lm.server"
        script.write_text(SPIN)
        hog = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.DEVNULL, start_new_session=True)
    elif why == "ai-file":
        model = tmp_path / "some-model.gguf"
        model.write_bytes(bytes(mmap.PAGESIZE))
        hog = spawn(f"import mmap\nf = open({str(model)!r}, 'rb')\nm = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)\nf.close()\nm[0]\n" + SPIN)
    else:
        hog = spawn(code)
    if why == "exempt":
        args = options("--exempt", psutil.Process(hog.pid).name())
    if why == "protected":
        protected = {hog.pid}
    if why == "front":
        monkeypatch.setattr(pk, "front_app_pid", lambda: hog.pid)
    if why == "dry-run":
        args = options("--dry-run")
    _, calls = run_cpu_guard(args, monkeypatch, hog.pid, seconds=3.5, protected=protected)
    survived = hog.poll() is None
    hog.kill()
    hog.wait()
    assert survived and calls == []
    assert ("[DRY RUN] Would slow down" in log_text() and "[DRY RUN] Would kill" in log_text()) if why == "dry-run" else log_text() == ""


# ── CPU: deciding, with simulated time ───────────────────────────────────────
class Simulation:
    def __init__(self, args: argparse.Namespace, proc: psutil.Process, monkeypatch: pytest.MonkeyPatch) -> None:
        self.guard, self.events, self.now = pk.CpuGuard(args), [], 0.0
        self.group = pk.CpuGroup(usage=100, hot_since=0.0, rates={proc: 100.0})
        self.guard.groups = {proc.pid: self.group}
        self.guard.cores = 10
        monkeypatch.setattr(self.guard, "measure", lambda procs, now: None)
        monkeypatch.setattr(self.guard, "targets", lambda group, protected: [proc])
        monkeypatch.setattr(self.guard, "full_speed", lambda keys: self.events.append(("restore", self.now)) if list(keys) else None)
        monkeypatch.setattr(self.guard, "lost_children", lambda since: [])
        monkeypatch.setattr(self.guard, "follow_children", lambda procs: None)
        monkeypatch.setattr(pk, "is_slowed", lambda pid: False)
        monkeypatch.setattr(pk.os, "setpriority", lambda *a: self.events.append(("slow", self.now)))
        monkeypatch.setattr(pk, "end_processes", lambda procs, reason, args: self.events.append(("kill", self.now)))
        monkeypatch.setattr(pk, "SYSTEM_PATHS", pk.re.compile("^$"))

    def run(self, until: float, busy: bool) -> list[tuple[str, float]]:
        self.guard.busy_since = self.now if busy else None
        self.guard.calm_since = None if busy else self.now
        while self.now < until:
            self.now += 5
            self.guard.cycle([], set(), self.now)
        return self.events


@pytest.fixture
def simulate(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Simulation]:
    child = spawn(SLEEP)
    proc = snapshot(child.pid)[0]
    return lambda *argv: Simulation(options(*argv), proc, monkeypatch)


def test_busy_mac_slows_after_two_minutes_and_kills_three_minutes_later(simulate: Any) -> None:
    assert simulate().run(330, busy=True)[:2] == [("slow", 120.0), ("kill", 300.0)]


def test_hog_on_half_the_cores_gets_half_the_time(simulate: Any) -> None:
    simulation = simulate()
    simulation.group.usage = 600
    assert simulation.run(100, busy=True) == [("slow", 60.0)]


def test_mac_that_is_not_busy_only_slows_after_ten_minutes(simulate: Any) -> None:
    assert simulate().run(3600, busy=False) == [("slow", 600.0)]


def test_job_slowed_long_ago_gets_the_full_time_when_the_mac_becomes_busy(simulate: Any) -> None:
    simulation = simulate()
    assert simulation.run(1500, busy=False) == [("slow", 600.0)]
    assert simulation.run(1680, busy=True)[1:] == [("kill", 1680.0)]


@pytest.mark.parametrize("why", ["nohup", "claude", "tmux", "system"])
def test_hog_that_is_slowed_but_never_killed(why: str, spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    pid = spawn(SPIN).pid
    if why == "nohup":
        monkeypatch.setattr(pk, "ignores_hangup", lambda pid: True)
    if why == "claude":
        monkeypatch.setattr(pk, "is_claude", lambda proc: True)
    if why == "tmux":
        monkeypatch.setattr(pk, "KEEPERS", {psutil.Process(pid).name()})
    if why == "system":
        monkeypatch.setattr(pk, "SYSTEM_PATHS", pk.re.compile("^/"))
    _, calls = run_cpu_guard(options(), monkeypatch, pid, seconds=7)
    assert (pid, pk.PRIO_DARWIN_BG) in calls and psutil.pid_exists(pid) and "Killed" not in log_text()


def test_dry_run_leaves_the_state_of_a_crash_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    state = pk.LOG_FILE.with_suffix(".slowed.json")
    state.write_text("[]")
    pk.CpuGuard(options("--dry-run"))
    assert state.exists()


def test_hunting_mode_kills_a_hog_even_when_the_mac_is_not_busy(simulate: Any) -> None:
    assert simulate("--hunting-mode").run(800, busy=False)[:2] == [("slow", 600.0), ("kill", 780.0)]


def test_full_speed_returns_when_the_mac_is_calm_and_waits_longer_each_time(simulate: Any) -> None:
    simulation = simulate("--cpu-kill-time", "99999")
    simulation.run(120, busy=True)
    simulation.run(300, busy=False)
    simulation.run(500, busy=True)
    events = simulation.run(900, busy=False)
    assert [name for name, _ in events] == ["slow", "restore", "slow", "restore"]
    first, second = events[1][1] - 120, events[3][1] - 500
    assert (first, second) == (60.0, 120.0)


@pytest.mark.parametrize(("busy", "usage", "restored"), [(True, 40, False), (True, 2, True), (False, 40, True)])
def test_slowed_hog_counts_as_calm_only_when_that_is_sure(busy: bool, usage: float, restored: bool, simulate: Any) -> None:
    simulation = simulate()
    simulation.run(120, busy=True)
    simulation.group.hot_since, simulation.group.usage = None, usage
    assert (("restore", 125.0) in simulation.run(130, busy=busy)) is restored


def test_speed_is_given_back_on_exit_and_after_a_crash(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    hog = spawn(SPIN)
    guard, calls = run_cpu_guard(options("--cpu-kill-time", "999"), monkeypatch, hog.pid, seconds=2)
    assert guard.state_file.exists() and calls[-1] == (hog.pid, pk.PRIO_DARWIN_BG)
    pk.CpuGuard(options())  # a new start after a crash
    assert calls[-1] == (hog.pid, 0) and not guard.state_file.exists()
    guard.save_state()
    calls.clear()
    guard.close()
    assert calls == [(hog.pid, 0)] and not guard.state_file.exists()


# The parent starts a child in another process group when it gets a line, as a shell does with a job.
STARTS_JOB = READY + "import subprocess, sys, threading, time\nsys.stdin.readline()\nkid = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)\nprint(kid.pid, flush=True)\nwhile True: pass"


@pytest.mark.parametrize("end", ["calm", "exit", "crash", "calm-and-parent-died", "exit-and-parent-died", "crash-and-parent-died", "next-cycle-and-parent-died"])
def test_child_in_another_group_gets_its_speed_back_too(end: str, spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    parent = spawn(STARTS_JOB, stdin=subprocess.PIPE)
    procs = snapshot(parent.pid)
    guard = pk.CpuGuard(options())
    guard.groups = {parent.pid: pk.CpuGroup(usage=100, hot_since=0.0, rates={procs[0]: 100.0})}
    monkeypatch.setattr(guard, "measure", lambda procs, now: None)
    guard.slow(parent.pid, guard.groups[parent.pid], set(), 0.0, is_lone=False)
    assert pk.is_slowed(parent.pid)
    parent.stdin.write("\n")
    parent.stdin.flush()
    child = psutil.Process(int(parent.stdout.readline()))
    try:
        assert pk.is_slowed(child.pid) and os.getpgid(child.pid) != os.getpgid(parent.pid)
        if "died" not in end:
            guard.cycle(snapshot(parent.pid, child.pid), set(), 5.0)
        else:  # before the guard has seen the child
            parent.kill()
            parent.wait()
        if end.startswith("next-cycle"):  # what the loop does: the group is gone, then comes a cycle
            guard.groups.clear()
            guard.cycle(snapshot(parent.pid, child.pid), set(), 5.0)
            assert not pk.is_slowed(child.pid), "before a restore, an exit or a crash"
            guard.close()
        elif end.startswith("calm"):
            guard.restore(parent.pid, guard.groups[parent.pid], "test")
        elif end.startswith("exit"):
            guard.close()
        else:
            pk.CpuGuard(options())
        assert not pk.is_slowed(child.pid)
        assert not guard.state_file.exists()
        assert "died" in end or not pk.is_slowed(parent.pid)
    finally:
        child.kill()


def test_job_of_a_program_that_ends_during_the_listing_is_found(orphan: Any, spawn: Any) -> None:
    ended, guard = spawn(SLEEP), pk.CpuGuard(options())
    guard.slow_since = time.time() - 1
    guard.touched[pk.key_of(psutil.Process(ended.pid))] = ended.pid
    guard.save_state()
    ended.kill()
    ended.wait()
    child = orphan()
    os.setpriority(pk.PRIO_DARWIN_PROCESS, child.pid, pk.PRIO_DARWIN_BG)
    guard.cycle([], set(), 5.0)  # neither of the two is in this list
    assert guard.state_file.exists()
    guard.cycle(snapshot(child.pid), set(), 10.0)
    assert not pk.is_slowed(child.pid)
    guard.cycle(snapshot(child.pid), set(), 15.0)
    assert guard.touched == {} and not guard.state_file.exists()


@pytest.mark.parametrize("end", ["next-cycle", "restore", "exit", "crash"])
def test_lost_child_is_not_forgotten_while_launchd_does_not_answer(end: str, orphan: Any, spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    ended, guard = spawn(SLEEP), pk.CpuGuard(options())
    guard.slow_since = time.time() - 1
    guard.touched[pk.key_of(psutil.Process(ended.pid))] = ended.pid
    guard.save_state()
    ended.kill()
    ended.wait()
    child = orphan()
    os.setpriority(pk.PRIO_DARWIN_PROCESS, child.pid, pk.PRIO_DARWIN_BG)
    monkeypatch.setattr(pk, "launchd_jobs", lambda uids: (set(), set()))
    if end == "restore":
        guard.groups[ended.pid] = pk.CpuGroup(slowed_at=1.0)
        guard.restore(ended.pid, guard.groups[ended.pid], "test")
    elif end == "exit":
        guard.close()
    elif end == "crash":
        pk.CpuGuard(options())
    guard.cycle(snapshot(child.pid), set(), 5.0) if end in ("next-cycle", "restore") else None
    assert pk.is_slowed(child.pid) and guard.state_file.exists()
    monkeypatch.setattr(pk, "launchd_jobs", lambda uids: (set(), set(uids)))
    guard.cycle(snapshot(child.pid), set(), 10.0) if end in ("next-cycle", "restore") else pk.CpuGuard(options())
    assert not pk.is_slowed(child.pid) and not guard.state_file.exists()


def test_real_loop_slows_a_hog_and_frees_the_job_it_left_behind(spawn: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The whole monitor. The hog starts a job in a group of its own once it is slow, then exits."""
    go, pid_file = tmp_path / "go", tmp_path / "pid"
    hog = spawn(f"import os, subprocess, sys\nprint('ready', flush=True)\nwhile not os.path.exists({str(go)!r}): sum(range(20000))\nkid = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)\nopen({str(pid_file)!r}, 'w').write(str(kid.pid))")
    real, sleep, started = psutil.process_iter, time.sleep, time.monotonic()

    def job() -> int:
        return int(pid_file.read_text() or 0) if pid_file.exists() else 0

    monkeypatch.setattr(pk.psutil, "process_iter", lambda attrs=None: (p for p in real(attrs) if p.pid in (hog.pid, job())))
    monkeypatch.setattr(pk, "pressure_relief", lambda *a: None)
    monkeypatch.setattr(pk, "SMOOTH_SEC", 0.2)
    monkeypatch.setattr(pk, "LONE_FACTOR", 1)
    seen: list[bool] = []

    def tick(_seconds: float) -> None:
        sleep(0.3)
        if pk.is_slowed(hog.pid) and not go.exists():
            go.touch()
        if job() and not seen:
            seen.append(pk.is_slowed(job()))
        if hog.poll() is not None and job() and not pk.is_slowed(job()) or time.monotonic() - started > 25:
            raise KeyboardInterrupt

    monkeypatch.setattr(pk.time, "sleep", tick)
    args = options("--no-stray-guard", "--cpu", "50")
    args.cpu_time = 1
    try:
        with pytest.raises(KeyboardInterrupt):
            pk.monitor(args)
        assert seen == [True], "the job has inherited the slow mode"
        assert hog.poll() is not None and not pk.is_slowed(job()) and not list(tmp_path.glob("*.slowed.json"))
    finally:
        if job():
            os.kill(job(), signal.SIGKILL)


def test_slow_job_of_launchd_is_not_taken_for_a_lost_child(orphan: Any, spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    known, job = spawn(SLEEP), orphan()
    monkeypatch.setattr(pk, "launchd_jobs", lambda uids: ({job.pid}, set(uids)))
    os.setpriority(pk.PRIO_DARWIN_PROCESS, job.pid, pk.PRIO_DARWIN_BG)
    guard = pk.CpuGuard(options())
    guard.touched[pk.key_of(psutil.Process(known.pid))] = known.pid
    guard.close()
    assert pk.is_slowed(job.pid)


def test_child_gets_its_speed_back_when_its_group_has_ended(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    child = spawn(SLEEP)
    guard = pk.CpuGuard(options())
    os.setpriority(pk.PRIO_DARWIN_PROCESS, child.pid, pk.PRIO_DARWIN_BG)
    guard.touched[pk.key_of(psutil.Process(child.pid))] = 12345
    guard.cycle(snapshot(child.pid), set(), 5.0)
    assert not pk.is_slowed(child.pid) and guard.touched == {}


def test_process_that_somebody_else_slowed_is_left_as_it_is(spawn: Any) -> None:
    hog = spawn(SPIN)
    os.setpriority(pk.PRIO_DARWIN_PROCESS, hog.pid, pk.PRIO_DARWIN_BG)
    guard = pk.CpuGuard(options())
    guard.groups = {hog.pid: pk.CpuGroup(usage=100, hot_since=0.0, rates={snapshot(hog.pid)[0]: 100.0})}
    guard.slow(hog.pid, guard.groups[hog.pid], set(), 0.0, is_lone=False)
    guard.close()
    assert pk.is_slowed(hog.pid)


def test_short_dip_does_not_restart_the_busy_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    guard, used, total = pk.CpuGuard(options()), 0.0, 0.0
    since = []
    monkeypatch.setattr(pk, "SMOOTH_SEC", 0.1)
    for step, load in enumerate([95, 95, 75, 95, 75, 95, 40, 95]):
        used, total = used + load, total + 100
        monkeypatch.setattr(pk.psutil, "cpu_times", lambda used=used, total=total: _times(used, total - used))
        guard.measure([], float(step))
        since.append(guard.busy_since)
    assert since == [None, 1.0, 1.0, 1.0, 1.0, 1.0, None, 7.0]


def test_guards_survive_a_cycle_with_memory_pressure(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """All listings share the objects of psutil, so one must not take away the fields another needs."""
    child, killed = spawn(SPIN), []
    real = psutil.process_iter
    monkeypatch.setattr(pk.psutil, "process_iter", lambda attrs=None: (p for p in real(attrs) if p.pid in (child.pid, os.getpid())))
    monkeypatch.setattr(pk.psutil, "virtual_memory", lambda: SimpleNamespace(percent=95.0, total=64 * 1024**3))
    monkeypatch.setattr(pk, "ai_model_pids", lambda procs: set())
    monkeypatch.setattr(pk, "kill_process", lambda proc, *a, **k: killed.append(proc.pid))
    cycles = iter(range(3))
    monkeypatch.setattr(pk.time, "sleep", lambda s: next(cycles, None) is not None or (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        pk.monitor(options("--cpu-time", "10", "--grace", "0"))
    assert set(killed) == {child.pid}


# ── AI models ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    "name",
    ["llama-server", "llama-cli", "mlx_lm.server", "mlx-serve", "mlx_vlm.server", "vmlx", "vMLX", "mplx", "omlx", "ollama", "LM Studio", "lms", "sd-server", "stable-diffusion", "diffusion-cli", "whisper-cli", "vllm", "koboldcpp", "llm-ext", "mlx-decision"],
)
def test_ai_runtimes_are_known_by_name(name: str) -> None:
    assert pk.AI_NAME.search(name) or pk.AI_PATH.search(name)


@pytest.mark.parametrize("name", ["node", "python3.12", "Finder", "clang", "rustc", "sdef", "claude", "ffmpeg", "exocortex", "Google Chrome Helper"])
def test_other_programs_are_not_taken_for_ai_runtimes(name: str) -> None:
    assert not pk.AI_NAME.search(name)


def test_editing_a_file_about_mlx_is_not_running_a_model(spawn: Any) -> None:
    child = spawn("# llama.gguf\n" + SLEEP, "mlx_notes.txt")
    assert pk.ai_model_pids([psutil.Process(child.pid)]) == set()


@pytest.mark.parametrize("problem", ["silent", "timeout"])
def test_process_that_cannot_be_inspected_is_spared(problem: str, spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    child = spawn(SLEEP)

    def lsof(command: list[str], **kwargs: Any) -> Any:
        if problem == "timeout":
            raise subprocess.TimeoutExpired(command, 15)
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(pk.subprocess, "run", lsof)
    assert pk.ai_model_pids([psutil.Process(child.pid)]) == {child.pid}
    assert not pk.AiModels, "only for this time"


def test_loading_a_model_is_not_a_leak(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    child, killed = spawn(SLEEP), []
    real = psutil.process_iter
    monkeypatch.setattr(pk.psutil, "process_iter", lambda attrs=None: (p for p in real(attrs) if p.pid == child.pid))
    monkeypatch.setattr(pk, "is_leaking", lambda *a, **k: True)
    monkeypatch.setattr(pk, "is_critical_threat", lambda *a: True)
    monkeypatch.setattr(pk, "pressure_relief", lambda *a: None)
    monkeypatch.setattr(pk, "kill_process", lambda *a, **k: killed.append(1))
    monkeypatch.setattr(pk.time, "sleep", lambda s: (_ for _ in ()).throw(KeyboardInterrupt))
    for models, expected in (({child.pid}, []), (set(), [1])):
        monkeypatch.setattr(pk, "ai_model_pids", lambda procs, models=models: models)
        pk.ProcessTable.clear()
        with pytest.raises(KeyboardInterrupt):
            pk.monitor(options("--grace", "0", "--conf", "1", "--no-cpu-guard", "--no-stray-guard"))
        assert killed == expected
    assert "runs an AI model" in log_text()


@pytest.mark.parametrize(("percent", "model_gb", "relief"), [(92.0, 30, False), (92.0, 0, True), (98.0, 30, True)])
def test_memory_of_a_model_does_not_start_pressure_relief(percent: float, model_gb: int, relief: bool, spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    model, other, killed = spawn(SLEEP), spawn(SLEEP), []
    real = psutil.process_iter
    monkeypatch.setattr(pk.psutil, "process_iter", lambda attrs=None: (p for p in real(attrs) if p.pid in (model.pid, other.pid)))
    monkeypatch.setattr(pk.psutil, "virtual_memory", lambda: SimpleNamespace(percent=percent, total=64 * 1024**3))
    monkeypatch.setattr(pk, "footprint", lambda pid: model_gb * 1024**3 if pid == model.pid else 0)
    monkeypatch.setattr(pk, "ai_model_pids", lambda procs: {proc.pid for proc in procs if proc.pid == model.pid})
    monkeypatch.setattr(pk, "kill_process", lambda proc, *a: killed.append(proc.pid))
    pk.pressure_relief(options(), 0.0)
    assert (other.pid in killed) is relief
    assert (model.pid in killed) is (percent >= pk.RAM_CRITICAL_PCT or model_gb == 0)


def test_footprint_and_nohup_are_readable(spawn: Any) -> None:
    assert pk.footprint(os.getpid()) > 1024**2
    plain = spawn(SLEEP)
    assert not pk.ignores_hangup(plain.pid)


# ── strays ───────────────────────────────────────────────────────────────────
def check(guard: pk.StrayGuard, now: float, *procs: psutil.Process, protected: set[int] | None = None) -> None:
    guard.cycle(snapshot(*(proc.pid for proc in procs)), protected or set(), now)


def dead_pid() -> str:
    child = subprocess.Popen(["/usr/bin/true"])
    child.wait()
    return str(child.pid)


NODE_TOOL = "/x/node_modules/esbuild/bin/esbuild"


def test_node_stray_is_killed_with_its_children_after_ten_minutes(orphan: Any) -> None:
    stray = orphan("import subprocess\np = subprocess.Popen(['/bin/sleep', '60'])\n" + SLEEP, NODE_TOOL)
    child = stray.children()[0]
    guard = pk.StrayGuard(options())
    check(guard, 0, stray)
    check(guard, 595, stray)
    assert is_alive(stray)
    check(guard, 630, stray)
    assert not is_alive(stray) and not is_alive(child)
    assert "reason=node-stray" in log_text()


def test_leftover_of_an_ended_claude_session_is_killed_after_two_minutes(orphan: Any) -> None:
    ended, running = orphan(CLAUDE_PID=dead_pid()), orphan(CLAUDE_PID=str(os.getpid()))
    guard = pk.StrayGuard(options())
    check(guard, 0, ended, running)
    check(guard, 90, ended, running)
    assert is_alive(ended)
    check(guard, 125, ended, running)
    assert not is_alive(ended) and is_alive(running)
    assert "reason=claude-leftover" in log_text()


def test_session_register_decides_when_only_the_session_id_is_known(spawn: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    proc, env = psutil.Process(spawn(SLEEP).pid), {"CLAUDE_CODE_SESSION_ID": "abc"}
    monkeypatch.setattr(pk.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(tmp_path)))
    folder = tmp_path / ".claude" / "sessions"
    folder.mkdir(parents=True)
    assert pk.session_is_running(env, proc) is True, "without a register nothing can be said"
    (folder / "notes.json").write_text("[1, 2")
    (folder / f"{os.getppid()}.json").write_text("[1, 2")
    assert pk.session_is_running(env, proc) is True, "the entry of a running process cannot be read"
    (folder / f"{os.getppid()}.json").write_text("[1, 2]")
    (folder / f"{dead_pid()}.json").write_text("[1, 2]")
    assert pk.session_is_running(env, proc) is False
    (folder / f"{os.getpid()}.json").write_text('{"sessionId": "abc"}')
    assert pk.session_is_running(env, proc) is True
    assert pk.session_is_running({}, proc) is None


SERVER = "import socket\ns = socket.socket()\ns.bind(('127.0.0.1', 0))\ns.listen()\n"


@pytest.mark.parametrize("why", ["plain", "live-session", "server", "unix-server", "nohup", "nohup-child", "job", "unknown-user", "protected", "exempt", "iterm-only", "dry-run"])
def test_orphan_that_must_be_kept(why: str, orphan: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    gone, args, protected = {"CLAUDE_PID": dead_pid()}, options(), set()
    if why == "plain":  # no parent, but nothing says that it was left behind
        stray = orphan()
    elif why == "live-session":
        stray = orphan(SLEEP, NODE_TOOL, CLAUDE_PID=str(os.getpid()))
    elif why == "server":
        stray = orphan(SERVER + SLEEP, NODE_TOOL, **gone)
    elif why == "unix-server":
        path = f"/tmp/pk-test-{os.getpid()}.sock"
        stray = orphan(f"import socket\ns = socket.socket(socket.AF_UNIX)\ns.bind({path!r})\ns.listen()\n" + SLEEP, NODE_TOOL, **gone)
        os.unlink(path)
    elif why == "nohup-child":
        stray = orphan("import subprocess, time\nsubprocess.Popen(['nohup', '/bin/sleep', '60'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\ntime.sleep(0.5)\n" + SLEEP, NODE_TOOL, **gone)
    elif why == "nohup":
        stray = orphan(prefix=("nohup",), **gone)
    else:
        stray = orphan(SLEEP, NODE_TOOL, **gone)
    if why == "job":
        monkeypatch.setattr(pk, "launchd_jobs", lambda uids: ({stray.pid}, set(uids)))
    if why == "unknown-user":
        monkeypatch.setattr(pk, "launchd_jobs", lambda uids: (set(), set()))
    if why == "protected":
        protected = {stray.pid}
    if why in ("exempt", "iterm-only", "dry-run"):
        args = options("--exempt", stray.name()) if why == "exempt" else options(f"--{why}")
    guard = pk.StrayGuard(args)
    for now in (0, 1000, 2000):
        check(guard, now, stray, protected=protected)
    assert is_alive(stray)
    assert ("[DRY RUN] Would kill" in log_text()) if why == "dry-run" else log_text() == ""


# ── zombies ──────────────────────────────────────────────────────────────────
def zombie_parent(spawn: Any, count: int, extra: str = "") -> tuple[psutil.Process, list[int]]:
    code = f"import subprocess, time\n{extra}kids = [subprocess.Popen(['/usr/bin/true']) for _ in range({count})]\ntime.sleep(1)\n" + READY + "while True: time.sleep(60)"
    parent = psutil.Process(spawn(code).pid)
    zombies = [child.pid for child in parent.children() if child.status() == psutil.STATUS_ZOMBIE]
    assert len(zombies) == count
    return parent, zombies


def test_parent_that_piles_up_zombies_is_asked_then_killed(spawn: Any) -> None:
    parent, zombies = zombie_parent(spawn, 3)
    guard = pk.StrayGuard(options("--zombies", "3"))
    for now in (0, 590, 625):
        guard.cycle(snapshot(parent.pid, *zombies), set(), now)
    assert is_alive(parent) and "3 zombie(s) left" in log_text()
    guard.cycle(snapshot(parent.pid, *zombies), set(), 656)
    assert is_alive(parent), "it gets a minute to answer"
    guard.cycle(snapshot(parent.pid, *zombies), set(), 690)
    assert not is_alive(parent) and "reason=zombies" in log_text()


def test_parent_that_answers_the_signal_is_kept(spawn: Any) -> None:
    parent, zombies = zombie_parent(spawn, 2, "import signal\nkids = []\n")
    parent.kill()
    collect = "import signal\ndef collect(*_):\n    [kid.poll() for kid in kids]\nsignal.signal(signal.SIGUSR1, collect)\n"
    code = collect + "import subprocess, time\nkids = [subprocess.Popen(['/usr/bin/true']) for _ in range(2)]\ntime.sleep(1)\nsignal.signal(signal.SIGCHLD, collect)\n" + READY + "while True: time.sleep(60)"
    parent = psutil.Process(spawn(code).pid)
    zombies = [child.pid for child in parent.children()]
    guard = pk.StrayGuard(options("--zombies", "2"))
    for now in (0, 610):
        guard.cycle(snapshot(parent.pid, *zombies), set(), now)
    time.sleep(0.5)
    assert parent.children() == []
    guard.cycle(snapshot(parent.pid, *zombies), set(), 700)
    assert is_alive(parent)


def test_iterm_only_leaves_other_parents_of_zombies_alone(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    parent, zombies = zombie_parent(spawn, 2)
    monkeypatch.setattr(pk, "is_descendant_of_iterm", lambda proc: False)
    guard = pk.StrayGuard(options("--zombies", "2", "--iterm-only"))
    for now in (0, 610, 700, 800):
        guard.cycle(snapshot(parent.pid, *zombies), set(), now)
    assert is_alive(parent)


def test_few_zombies_are_only_logged_once(spawn: Any) -> None:
    parent, zombies = zombie_parent(spawn, 2)
    guard = pk.StrayGuard(options())
    for now in (0, 610, 700, 800):
        guard.cycle(snapshot(parent.pid, *zombies), set(), now)
    assert is_alive(parent) and log_text().count("zombie(s)") == 1


# ── small parts ──────────────────────────────────────────────────────────────
def test_exempt_knows_scripts_modules_and_containers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "server.py"
    script.write_text("import time\ntime.sleep(60)")
    server = subprocess.Popen([sys.executable, str(script)])
    try:
        time.sleep(0.3)
        proc = psutil.Process(server.pid)
        assert pk.is_exempt(proc, options("--exempt", "server.py"))
        assert pk.is_exempt(proc, options("--exempt", proc.name()))
        assert not pk.is_exempt(proc, options("--exempt", "other.py")) and not pk.is_exempt(proc, options())
    finally:
        server.kill()
        server.wait()
    monkeypatch.setattr(pk, "get_docker_container_stats", lambda: {"abc": {"name": "db", "memory_usage_bytes": 1}})
    args = options("--exempt", "db")
    pk.DockerContainers.clear()
    pk.monitor_docker_containers(args, pk.DynamicParams.from_args(args), pk.SystemInfo(32, 8, "x"))
    assert "abc" not in pk.DockerContainers


def test_count_descendants() -> None:
    assert pk.count_descendants({1: 0, 2: 1, 3: 2, 4: 2, 5: 4}) == {1: 4, 2: 3, 4: 1}
    assert pk.count_descendants({7: 8, 8: 7})[7] == 1  # a loop from reused PIDs must end


def test_daemon_keeps_every_new_option() -> None:
    args = options("--install-daemon", "--exempt", "HandBrakeCLI", "--exempt", "My App", "--cpu-time", "300", "--dry-run", "--no-stray-guard")
    again = options(*pk.daemon_arguments(args))
    assert (again.exempt, again.cpu_time, again.dry_run, again.no_stray_guard) == (["HandBrakeCLI", "My App"], 300, True, True)
