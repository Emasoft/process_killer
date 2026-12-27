"""Tests for process_killer.

Only child processes started here are ever killed. Every other kill, launchctl and docker call is a fake.
"""

from __future__ import annotations

import argparse
import os
import plistlib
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

IGNORES_SIGTERM = "import signal,time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nprint('ready', flush=True)\ntime.sleep(60)"


class Stop(Exception):
    """Raised in place of the sleep at the end of a monitor cycle."""


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(pk, "LOG_FILE", tmp_path / "log.txt")
    monkeypatch.setattr(pk, "DAEMON_PLIST_PATH", str(tmp_path / "daemon.plist"))
    monkeypatch.setattr(pk, "require_root", lambda: None)
    monkeypatch.setattr(pk.SystemInfo, "optimize_params", lambda self, args: None)
    for table in (pk.ProcessTable, pk.DockerContainers, pk.Recidivism):
        table.clear()
    factories = pk.ProcessTable.default_factory, pk.DockerContainers.default_factory
    yield
    pk.ProcessTable.default_factory, pk.DockerContainers.default_factory = factories


@pytest.fixture
def notes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []
    monkeypatch.setattr(pk, "notify", lambda title, message: seen.append(title))
    return seen


@pytest.fixture
def spawn() -> Iterator[Callable[..., subprocess.Popen[str]]]:
    children: list[subprocess.Popen[str]] = []

    def start(code: str = "print('ready', flush=True)\nimport time\ntime.sleep(60)") -> subprocess.Popen[str]:
        child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        assert child.stdout and child.stdout.readline().strip() == "ready"
        children.append(child)
        return child

    yield start
    for child in children:
        child.kill()
        child.wait()


def parse(*argv: str) -> argparse.Namespace:
    return pk.build_parser().parse_args(argv)


def log_text() -> str:
    return pk.LOG_FILE.read_text(encoding="utf-8") if pk.LOG_FILE.exists() else ""


def one_cycle(args: argparse.Namespace, monkeypatch: pytest.MonkeyPatch) -> None:
    def stop(_seconds: float) -> None:
        raise Stop

    with monkeypatch.context() as m:
        m.setattr(pk.time, "sleep", stop)
        with pytest.raises(Stop):
            pk.monitor(args)


def only(monkeypatch: pytest.MonkeyPatch, pid: int) -> None:
    real = pk.list_processes
    monkeypatch.setattr(pk, "list_processes", lambda: [p for p in real() if p.pid == pid])


# ── killing ──────────────────────────────────────────────────────────────────
def test_critical_kill_is_announced_after_the_kill(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    child, seen = spawn(), []
    monkeypatch.setattr(pk, "notify", lambda title, message: seen.append((title, child.poll() is None)))
    pk.kill_process(psutil.Process(child.pid), "critical-leak", 1.0, parse())
    assert seen == [("CRITICAL Memory Leak!", False)]
    assert f"Killed PID {child.pid}" in log_text()


def test_process_that_ignores_sigterm_is_killed(spawn: Any, notes: list[str]) -> None:
    child = spawn(IGNORES_SIGTERM)
    pk.kill_process(psutil.Process(child.pid), "leak", 1.0, parse())
    assert not psutil.pid_exists(child.pid)
    assert f"Killed PID {child.pid}" in log_text()


def test_failed_kill_is_logged_and_not_announced(notes: list[str]) -> None:
    def denied() -> None:
        raise psutil.AccessDenied(1)

    fake: Any = SimpleNamespace(pid=1, name=lambda: "x", memory_info=lambda: SimpleNamespace(rss=1), parent=lambda: None, terminate=denied)
    pk.kill_process(fake, "critical-leak", 1.0, parse())
    assert notes == []
    assert "Failed to kill PID 1 (x)" in log_text() and "Killed" not in log_text()


def test_notification_text_is_never_part_of_the_script(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(pk.subprocess, "run", lambda command, **kwargs: calls.append(command))
    evil = '-x \\" & (do shell script "id") & "'
    pk.notify("T", evil)
    assert calls[0][-3:] == ["--", evil, "T"]
    assert not any(evil in part for part in calls[0][:-3])


# ── who is a target ──────────────────────────────────────────────────────────
def test_monitor_finds_a_leak_but_never_touches_its_own_parents(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    child, killed = spawn(), []
    only(monkeypatch, child.pid)
    monkeypatch.setattr(pk, "is_leaking", lambda *a, **k: True)
    monkeypatch.setattr(pk, "is_critical_threat", lambda *a: True)
    monkeypatch.setattr(pk, "pressure_relief", lambda *a: None)
    monkeypatch.setattr(pk, "kill_process", lambda proc, reason, **k: killed.append((proc.pid, reason)))
    trees: list[set[int]] = [{child.pid}, set()]
    monkeypatch.setattr(pk, "own_process_tree", lambda: trees.pop(0))
    args = parse("--grace", "0", "--conf", "1", "--no-cpu-guard", "--no-stray-guard")
    one_cycle(args, monkeypatch)
    assert killed == []
    one_cycle(args, monkeypatch)
    assert killed == [(child.pid, "critical-leak")]


def test_pressure_relief_spares_the_tool_and_its_parents(monkeypatch: pytest.MonkeyPatch) -> None:
    killed: list[int] = []
    monkeypatch.setattr(pk, "kill_process", lambda proc, *a: killed.append(proc.pid))
    monkeypatch.setattr(pk.psutil, "virtual_memory", lambda: SimpleNamespace(percent=95.0, total=64 * 1024**3))
    monkeypatch.setattr(pk, "ai_model_pids", lambda procs: set())
    pk.pressure_relief(parse(), 0.0)
    own = pk.own_process_tree()
    assert {os.getpid(), os.getppid()} <= own
    assert killed and not set(killed) & own


def test_reused_pid_and_exited_pid_lose_their_samples(spawn: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    child = spawn()
    monkeypatch.setattr(pk, "pressure_relief", lambda *a: None)
    monkeypatch.setattr(pk, "kill_process", lambda *a, **k: None)
    args = parse("--grace", "0", "--no-cpu-guard", "--no-stray-guard")
    exited = 99_999_999
    pk.ProcessTable[exited].add(1)
    one_cycle(args, monkeypatch)
    assert exited not in pk.ProcessTable and child.pid in pk.ProcessTable
    samples = pk.ProcessTable[child.pid].rss_hist
    assert len(samples) == 1
    one_cycle(args, monkeypatch)
    assert len(samples) == 2
    rows = pk.process_table() or []
    monkeypatch.setattr(pk, "process_table", lambda: [(pid, ppid, start - 1000 * (pid == child.pid), *rest) for pid, ppid, start, *rest in rows])
    monkeypatch.setattr(psutil.Process, "create_time", lambda self: 1.0 if self.pid == child.pid else 2.0)
    one_cycle(args, monkeypatch)
    assert len(pk.ProcessTable[child.pid].rss_hist) == 1, "a new process with the same PID starts from nothing"


@pytest.mark.parametrize("wrong", [(1, 0), (2, 1.0), (3, 3), (4, "other")])
def test_another_layout_of_the_process_table_is_noticed(wrong: tuple[int, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    assert pk.process_table()
    me = psutil.Process()
    right: list[Any] = [me.pid, os.getppid(), me.create_time(), 2, me.name()[:15]]
    right[wrong[0]] = wrong[1]
    record = bytearray(648)
    pk.struct.pack_into("=qi", record, 0, int(right[2]), int(right[2] % 1 * 1e6))
    pk.struct.pack_into("=i", record, 40, right[0])
    pk.struct.pack_into("=i", record, 560, right[1])
    record[36] = right[3]
    record[243 : 243 + len(right[4])] = right[4].encode()

    def sysctl(mib: Any, count: int, answer: Any, size: Any, *_: Any) -> int:
        size._obj.value = 648
        if answer is not None:
            answer[:648] = bytes(record)
        return 0

    monkeypatch.setattr(pk, "libc", lambda: SimpleNamespace(sysctl=sysctl))
    assert pk.process_table() is None
    right[wrong[0]] = [me.pid, os.getppid(), me.create_time(), 2, me.name()[:15]][wrong[0]]
    pk.struct.pack_into("=qi", record, 0, int(right[2]), int(right[2] % 1 * 1e6))
    pk.struct.pack_into("=i", record, 560, right[1])
    record[36], record[243:260] = right[3], right[4].encode().ljust(17, b"\0")
    assert pk.process_table(), "the same record with the right value"


def test_listing_agrees_with_psutil(monkeypatch: pytest.MonkeyPatch) -> None:
    zombie = subprocess.Popen(["/usr/bin/true"])
    until = time.monotonic() + 30
    while psutil.Process(zombie.pid).status() != psutil.STATUS_ZOMBIE and time.monotonic() < until:
        time.sleep(0.05)
    pk.KnownProcesses.clear()
    try:
        for _ in ("first look", "with what is known from it"):
            mine = {proc.pid: dict(proc.info) for proc in pk.list_processes()}
            with monkeypatch.context() as patched:
                patched.setattr(pk, "process_table", lambda: None)  # not macOS, or another layout
                theirs = {proc.pid: dict(proc.info) for proc in pk.list_processes()}
            both = {pid for pid in mine.keys() & theirs.keys() if psutil.pid_exists(pid)}
            assert len(both) > 0.9 * len(theirs)
            same = [pid for pid in both if all(mine[pid][key] == theirs[pid][key] for key in ("ppid", "name", "create_time"))]
            assert len(same) > 0.98 * len(both), "some change their name or parent in between"
            assert any(len(mine[pid]["name"]) > 16 for pid in same), "macOS cuts names, psutil completes them"
            assert sum((mine[pid]["memory_info"] is None) == (theirs[pid]["memory_info"] is None) for pid in same) > 0.98 * len(same)
            assert mine[zombie.pid]["status"] == psutil.STATUS_ZOMBIE and mine[zombie.pid]["memory_info"] is None
            me, other = mine[os.getpid()], theirs[os.getpid()]
            assert me.keys() == other.keys() and abs(me["memory_info"].rss - other["memory_info"].rss) < 20 * 1024**2
            assert abs(me["cpu_times"].user + me["cpu_times"].system - other["cpu_times"].user - other["cpu_times"].system) < 2
    finally:
        zombie.wait()


def test_whitelist_uses_the_real_process_names() -> None:
    assert {"Dock", "SystemUIServer", "Spotlight", "coreservicesd", "Finder", "WindowServer"} <= pk.WHITELIST


# ── containers ───────────────────────────────────────────────────────────────
def test_container_counts_as_killed_only_when_docker_stopped_it(notes: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    answer = SimpleNamespace(returncode=1, stdout="", stderr="no such container")
    monkeypatch.setattr(pk.subprocess, "run", lambda command, **kwargs: answer)
    pk.kill_docker_container("abc", "web", "leak", parse())
    assert "Failed to stop container abc (web): no such container" in log_text() and "Killed" not in log_text()
    answer.returncode = 0
    pk.kill_docker_container("abc", "web", "leak", parse())
    assert "Killed Docker container abc (web)" in log_text()


@pytest.mark.parametrize(("text", "size"), [("1.5GiB", 1.5 * 1024**3), ("2TiB", 2 * 1024**4), ("0B", 0), ("--", 0)])
def test_parse_memory_string(text: str, size: float) -> None:
    assert pk.parse_memory_string(text) == int(size)


# ── daemon ───────────────────────────────────────────────────────────────────
class Launchctl:
    """A fake launchctl that keeps the state of the daemon."""

    def __init__(self) -> None:
        self.pid: int | None = None
        self.works = True
        self.crashes = False

    def __call__(self, command: list[str], **kwargs: Any) -> SimpleNamespace:
        if command[1] == "list":
            out = "" if self.pid is None else f'{{\n\t"PID" = {self.pid};\n}};' if self.pid else "{\n};"
            return SimpleNamespace(returncode=113 if self.pid is None else 0, stdout=out, stderr="")
        if self.works:
            started = command[1] in ("bootstrap", "load")
            self.pid = (0 if self.crashes else 4242) if started else None
        # Like the real legacy commands: 0 even after a failure.
        return SimpleNamespace(returncode=0, stdout="", stderr="" if self.works else "Load failed: 5")


@pytest.fixture
def launchctl(monkeypatch: pytest.MonkeyPatch) -> Launchctl:
    fake = Launchctl()
    monkeypatch.setattr(pk.subprocess, "run", fake)
    monkeypatch.setattr(pk.time, "sleep", lambda _seconds: None)
    return fake


def test_daemon_keeps_options_and_docker_engine_but_no_passwords(launchctl: Launchctl, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pk.shutil, "which", lambda _name: "/opt/x/docker")
    monkeypatch.setenv("DOCKER_HOST", "tcp://example:1")
    marker = "must-not-be-saved"
    for name in ("AUTH_CONFIG", "PASSWORD"):
        monkeypatch.setenv(f"DOCKER_{name}", marker)
    pk.install_daemon(parse("--install-daemon", "--docker", "--slope", "30", "--hunting-mode"))
    plist = plistlib.loads(Path(pk.DAEMON_PLIST_PATH).read_bytes())
    again = parse(*plist["ProgramArguments"][2:])
    assert (again.docker, again.slope, again.hunting_mode, again.install_daemon) == (True, 30, True, False)
    assert plist["EnvironmentVariables"]["DOCKER_HOST"] == "tcp://example:1"
    assert plist["EnvironmentVariables"]["HOME"] == str(Path.home())
    assert marker.encode() not in Path(pk.DAEMON_PLIST_PATH).read_bytes()
    assert "Daemon installed and started" in log_text()


def test_daemon_that_crashes_at_start_is_not_reported_as_started(launchctl: Launchctl, capsys: pytest.CaptureFixture[str]) -> None:
    launchctl.crashes = True
    pk.install_daemon(parse("--install-daemon"))
    assert "it exits right after its start" in capsys.readouterr().out
    assert "Daemon installed and started" not in log_text()
    pk.daemon_ctl("unload")  # a crashing daemon can still be stopped
    assert launchctl.pid is None


def test_daemon_that_does_not_stop_is_not_removed(launchctl: Launchctl) -> None:
    pk.install_daemon(parse("--install-daemon"))
    launchctl.works = False
    with pytest.raises(SystemExit):
        pk.daemon_ctl("unload")
    with pytest.raises(SystemExit, match="still running"):
        pk.uninstall_daemon()
    assert Path(pk.DAEMON_PLIST_PATH).exists()
    launchctl.works = True
    pk.uninstall_daemon()
    assert launchctl.pid is None and not Path(pk.DAEMON_PLIST_PATH).exists()


# ── options ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    "option",
    ["--recent=0", "--conf=0", "--grace=-1", "--cool=-1", "--child-wt=-1", "--notify-threshold=0", "--notify-window=0", "--high=101", "--low=0", "--high=80", "--interval=0", "--history=1"],
)
def test_bad_option_values_are_refused(option: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pk, "monitor", lambda args: pytest.fail("the monitor must not start"))
    monkeypatch.setattr(sys, "argv", ["process-killer", option])
    with pytest.raises(SystemExit, match=option.split("=")[0]):
        pk.main()


def test_history_sets_the_window_length(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pk, "monitor", lambda args: None)
    monkeypatch.setattr(sys, "argv", ["process-killer", "--history", "10"])
    pk.main()
    assert pk.ProcessTable[1].rss_hist.maxlen == pk.DockerContainers["a"].rss_hist.maxlen == 10


# ── end to end ───────────────────────────────────────────────────────────────
def test_real_leak_is_found_and_killed(spawn: Any, notes: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    child = spawn("import time\nprint('ready', flush=True)\nd = []\nwhile True:\n    d.append(b'x' * 10 * 1024 * 1024)\n    time.sleep(0.25)")
    only(monkeypatch, child.pid)
    monkeypatch.setattr(pk, "pressure_relief", lambda *a: None)
    monkeypatch.setattr(pk, "is_critical_threat", lambda *a: False)  # on a Mac with little RAM it would be one
    end, sleep = time.time() + 30, time.sleep

    def tick(_seconds: float) -> None:
        if child.poll() is not None or time.time() > end:
            raise Stop
        sleep(0.5)

    monkeypatch.setattr(pk.time, "sleep", tick)
    monkeypatch.setattr(sys, "argv", ["process-killer", "--hunting-mode", "--grace", "0", "--history", "4", "--growth", "20"])
    with pytest.raises(Stop):
        pk.main()
    assert child.poll() is not None
    line = next(x for x in log_text().splitlines() if "Killed PID" in x)
    assert "reason=leak" in line and float(line.split("slope≈")[1].split(" ")[0]) > 600
