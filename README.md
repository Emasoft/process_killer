# Process Killer

<div align="center">

[![CI/CD Pipeline](https://github.com/Emasoft/process_killer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Emasoft/process_killer/actions/workflows/ci.yml)
[![Security Scan](https://img.shields.io/badge/security-TruffleHog%20v3-green)](https://github.com/trufflesecurity/trufflehog)
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org)
[![macOS](https://img.shields.io/badge/platform-macOS-lightgrey)](https://www.apple.com/macos/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Development Status](https://img.shields.io/badge/status-alpha-red)](https://github.com/Emasoft/process_killer)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Checked with mypy](http://www.mypy-lang.org/static/mypy_badge.svg)](http://mypy-lang.org/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

</div>

---

## WARNING - ALPHA SOFTWARE

> **This software is in EARLY ALPHA stage and is NOT READY FOR PRODUCTION USE.**
>
> Use at your own risk. This tool can terminate system processes and Docker containers.
> Always test in a safe environment first.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Quick Start](#quick-start)
- [Installation](#installation)
  - [From Source](#from-source)
  - [System Requirements](#system-requirements)
- [Usage](#usage)
  - [Basic Usage](#basic-usage)
  - [Operation Modes](#operation-modes)
  - [Command Line Options](#command-line-options)
  - [Examples](#examples)
- [How It Works](#how-it-works)
  - [Memory Leak Detection](#memory-leak-detection)
  - [Memory Pressure Relief](#memory-pressure-relief)
  - [Adaptive Behavior](#adaptive-behavior)
- [Docker Support](#docker-support)
- [Daemon Installation](#daemon-installation)
- [Configuration](#configuration)
- [Security](#security)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## Overview

Process Killer is a macOS memory management watchdog that monitors and kills processes exhibiting memory leaks or causing high memory pressure. It uses linear regression analysis to detect persistent memory leaks and implements a scoring system for intelligent process termination.

## Features

- **Memory Leak Detection**: Linear regression analysis to identify processes with persistent memory growth
- **Two Operation Modes**:
  - **Protection Mode** (default): Only kills leaks when system RAM is critical (>=85%)
  - **Hunting Mode**: Aggressively kills all detected memory leaks
- **CPU Guard**: Slows down, then kills, what keeps the Mac busy for a long time
- **Stray Cleanup**: Ends Node processes and Claude Code leftovers without a parent, and parents that pile up zombies
- **AI Models Are Safe**: Recognises llama.cpp, MLX, LM Studio and others, and does not take a loading model for a leak
- **Docker Container Support**: Monitor and kill containers with memory leaks
- **Adaptive Heuristics**: Automatically adjusts parameters based on system configuration
- **Predictive Killing**: Terminates processes before they can crash the system
- **Native macOS Notifications**: Alerts for recurring problematic processes
- **iTerm2 Sandboxing**: Option to monitor only terminal-spawned processes
- **Comprehensive Logging**: All actions logged to `~/memory_leak_killer.log`
- **LaunchDaemon Support**: Can run automatically at system startup

## Quick Start

```bash
# Clone the repository
git clone https://github.com/Emasoft/process_killer.git
cd process_killer

# Install dependencies
uv sync

# Run with default settings (protection mode)
sudo uv run python process_killer.py

# Run in hunting mode (kills all leaks)
sudo uv run python process_killer.py --hunting-mode
```

## Installation

### From Source

1. **Prerequisites**:
   - macOS (Sonoma 14.x or later recommended)
   - Python 3.10+ (3.12 recommended)
   - [uv](https://github.com/astral-sh/uv) for dependency management
   - Docker CLI (optional, for container monitoring)

2. **Clone and Setup**:
   ```bash
   # Clone the repository
   git clone https://github.com/Emasoft/process_killer.git
   cd process_killer

   # Install uv if not already installed
   curl -LsSf https://astral.sh/uv/install.sh | sh

   # Install dependencies
   uv sync

   # Install pre-commit hooks (for development)
   uv run pre-commit install
   ```

3. **Verify Installation**:
   ```bash
   uv run python process_killer.py --version
   # Output: Process Killer v1.2.0
   ```

### System Requirements

- **Operating System**: macOS 10.15+ (optimized for Sonoma 14.x)
- **Python**: 3.10, 3.11, or 3.12
- **Memory**: Minimum 8GB RAM (16GB+ recommended)
- **Permissions**: Requires sudo/root access to monitor and kill processes

## Usage

### Basic Usage

```bash
# Run with default protection mode
sudo uv run python process_killer.py

# Or if installed globally
sudo process-killer
```

### Operation Modes

1. **Protection Mode** (default):
   - Only kills processes when system RAM usage >= 85%
   - Safe for production environments
   - Prevents system instability from memory pressure

2. **Hunting Mode**:
   - Kills ALL detected memory leaks immediately
   - Useful for development and testing
   - More aggressive leak prevention

### Command Line Options

```
usage: process_killer.py [-h] [--version]
                         [--install-daemon | --uninstall-daemon | --start | --stop]
                         [--interval INTERVAL] [--history HISTORY]
                         [--growth GROWTH] [--slope SLOPE] [--conf CONF]
                         [--grace GRACE] [--cool COOL] [--high HIGH]
                         [--low LOW] [--recent RECENT] [--child-wt CHILD_WT]
                         [--notify-threshold NOTIFY_THRESHOLD]
                         [--notify-window NOTIFY_WINDOW] [--iterm-only]
                         [--docker] [--protection-mode | --hunting-mode]
                         [--leak-threshold LEAK_THRESHOLD]
                         [--cpu CPU] [--cpu-time CPU_TIME]
                         [--cpu-kill-time CPU_KILL_TIME] [--cpu-high CPU_HIGH]
                         [--zombies ZOMBIES] [--exempt NAME]
                         [--no-cpu-guard] [--no-stray-guard] [--dry-run]
```

#### Key Options:

- `--interval INTERVAL`: Sampling interval in seconds (default: 5)
- `--history HISTORY`: Number of samples in regression window (default: 6)
- `--growth GROWTH`: Minimum net memory growth (MB) to consider a leak (default: 50)
- `--slope SLOPE`: Minimum growth rate (MB/min) to consider a leak (default: 20)
- `--conf CONF`: Consecutive confirmations before killing (default: 2)
- `--grace GRACE`: Seconds to ignore new processes (default: 60)
- `--cool COOL`: Cooldown after a process plateaus (default: 300)
- `--high HIGH`: RAM % to trigger pressure relief (default: 90)
- `--low LOW`: RAM % to stop pressure relief (default: 85)
- `--docker`: Enable Docker container monitoring
- `--iterm-only`: Only monitor iTerm2-spawned processes
- `--protection-mode`: Only kill when RAM is high (default)
- `--hunting-mode`: Kill all detected leaks
- `--leak-threshold`: Min RAM % for protection mode (default: 85)
- `--cpu CPU`: CPU usage, in percent of one core, that makes a process group a hog (default: 90)
- `--cpu-time SECONDS`: How long a hog may keep the Mac busy before it is slowed down (default: 120)
- `--cpu-kill-time SECONDS`: How long after that it is killed if the Mac is still busy (default: 180)
- `--cpu-high PERCENT`: CPU usage of the whole Mac that counts as busy (default: 85)
- `--zombies COUNT`: Zombies from which their parent is killed (default: 50)
- `--exempt NAME`: Never touch processes with this program or script name, or the container with this name. Can be repeated. For a Node server use the script (`--exempt server.js`): `--exempt node` protects every Node process
- `--no-cpu-guard`, `--no-stray-guard`: Turn these parts off
- `--dry-run`: Only log what would be done

### Examples

```bash
# 1. Default protection mode (safe for production)
sudo process-killer

# 2. Aggressive leak hunting (for development)
sudo process-killer --hunting-mode --slope 10 --growth 20

# 3. Custom thresholds for sensitive systems
sudo process-killer --high 80 --low 70 --leak-threshold 75

# 4. Monitor only terminal-spawned processes
sudo process-killer --iterm-only --hunting-mode

# 5. Include Docker container monitoring
sudo process-killer --docker --hunting-mode

# 6. More aggressive leak detection
sudo process-killer --slope 30 --growth 150 --history 10

# 7. Install as system daemon
sudo process-killer --install-daemon

# 8. Quick 15-minute development session
sudo process-killer --iterm-only --hunting-mode --notify-threshold 5
```

## How It Works

### Memory Leak Detection

A process is considered leaking when:
1. Its RSS (Resident Set Size) growth follows an upward slope >= `--slope` MB/min
2. Net growth is >= `--growth` MB within the sliding window
3. This pattern persists for `--conf` consecutive windows

### Memory Pressure Relief

When system RAM exceeds `--high` threshold:
1. All non-whitelisted processes are scored based on:
   - Leak confirmation status
   - Memory growth slope
   - Process age (younger = more suspicious)
   - Number of child processes
   - Current memory usage
2. Highest-scoring processes are terminated until RAM drops below `--low`

### CPU Hogs

What keeps the CPU full for a long time makes the Mac unresponsive, even when nothing leaks. The tool adds up the CPU usage of each process group, so a build made of many small processes counts as one.

| Situation | What happens |
|---|---|
| The whole Mac is at `--cpu-high` or more, and a group has used at least `--cpu` percent of a core for `--cpu-time` seconds (half of that if it uses half of all cores) | It is slowed down: macOS runs it in background mode, on the efficiency cores |
| The Mac then stays that busy for another `--cpu-kill-time` seconds, and the group still uses that much | It is killed |
| The Mac is not that busy | It is slowed down after five times `--cpu-time`, and killed only in hunting mode |

Full speed comes back when the group no longer wants the CPU, when it is the app in front, when the Mac has been calm for a minute, and when the tool stops.

While the Mac is overloaded, a slowed program can come almost to a halt. That is the purpose for a hog, but a program that needs only a little by now stands still as well, and the two look the same. So each gets a try at full speed after `--cpu-kill-time` seconds. If it is a hog again for `--cpu-time` seconds, and the Mac is still busy, it is killed. In hunting mode it is killed on a Mac that is not busy as well. One that is never killed is slowed down again, and waits twice as long for the next try. A Claude Code session is released as soon as it uses less than about two thirds of `--cpu`.

A hot Mac takes cores out of use, and is then full although much of the CPU looks idle. So the Mac also counts as busy when its programs want all cores. When many small programs fill it together, none of them is a hog, and this part does nothing.

- Never touched by this part: the app in front, whitelisted and `--exempt` names, AI models, and the tool with its parents.
- Slowed down, but not killed: programs of macOS, Claude Code sessions, tmux, PM2, and jobs started with `nohup`.
- Not recognised as part of the app in front: helpers that macOS runs as programs of their own, such as the tabs of Safari. They can be slowed down.
- Everything else can be killed, servers included. Protect a server with `--exempt`.

These protections are about the CPU. For a memory leak, or when the RAM is full, only whitelisted and `--exempt` names, AI models, and the tool with its parents are spared.

### Stray Processes and Zombies

- **Node strays**: Node, Bun, Deno or a tool below `node_modules` whose parent has been gone for 10 minutes.
- **Claude leftovers**: processes started by a Claude Code session that has ended, after 10 minutes. A server that needs longer than that to open its port is taken for one: protect it with `--exempt`.
- **Zombies**: a zombie holds no memory and cannot be killed. A parent that has kept `--zombies` or more of them for 10 minutes is asked to collect them, and killed a minute later if it does not.

Never taken for strays: jobs of launchd, servers that listen on a port or a socket, processes in a terminal or started with `nohup`, tmux, PM2, AI models, and anything around a running Claude session. Node hides that it was started with `nohup`, so use `--exempt` for a Node job that has to outlive its terminal.

The rules follow [node-close](https://github.com/AnnihilationWizard/node-close) and [rest-in-pid](https://github.com/jwchang0206/rest-in-pid), both MIT.

### AI Models

A model that loads grows by gigabytes in seconds, like the worst leak. The runtimes (llama.cpp, the MLX family, vMLX, LM Studio, Ollama, stable-diffusion.cpp, Whisper, vLLM, llm-ext and others) are recognised by name, or by the AI library or model file they have loaded. They never count as a leak, a CPU hog or a stray. Below 97% RAM they are not killed to free memory, and their share does not make the tool kill other processes.

### Try It First

`--dry-run` only writes to the log what would be done.

### Adaptive Behavior

The tool automatically adjusts based on:
- **System Configuration**:
  - 8GB systems: Aggressive parameters
  - 16GB systems: Moderate parameters
  - 64GB+ systems: Relaxed parameters
- **Memory Pressure**: Parameters tighten as RAM usage increases
- **Predictive Analysis**: Kills processes that would crash the system before next check

## Docker Support

Monitor and manage Docker containers:

```bash
# Enable Docker monitoring
sudo process-killer --docker

# Aggressive Docker leak hunting
sudo process-killer --docker --hunting-mode --slope 15

# Docker + iTerm2 only
sudo process-killer --docker --iterm-only
```

Requirements:
- Docker CLI must be installed and accessible
- Containers are monitored using the same leak detection algorithms
- Containers are gracefully stopped with `docker stop`

## Daemon Installation

Run Process Killer automatically at system startup:

```bash
# Install as LaunchDaemon
sudo process-killer --install-daemon

# Control the daemon
sudo process-killer --start   # Start the daemon
sudo process-killer --stop    # Stop the daemon

# Uninstall daemon
sudo process-killer --uninstall-daemon
```

The daemon:
- Runs in protection mode, unless you add other options to `--install-daemon`
- With `--docker`, uses the Docker engine selected by `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `DOCKER_TLS_VERIFY` and `DOCKER_CERT_PATH`. sudo removes these variables, so name the ones you use: `sudo --preserve-env=DOCKER_HOST process-killer --docker --install-daemon`
- Logs to `~/memory_leak_killer.log`
- Starts automatically at boot
- Can be controlled via `launchctl`

## Configuration

### Whitelisted Processes

The following critical system processes are never killed:
- kernel_task, launchd, loginwindow
- WindowServer, coreservicesd
- mds, mdworker, Spotlight
- Finder, Dock, SystemUIServer
- And many more system-critical processes

### Log File

All actions are logged to: `~/memory_leak_killer.log`

Format:
```
[2024-01-07 14:32:15] Killed PID 12345 (leaky_app) reason=leak rss=2048.5MB slope≈35.2MB/min
[2024-01-07 14:33:20] Protection mode: will only kill leaks when RAM >= 85%
```

## Security

This project implements comprehensive security measures:

1. **Secret Scanning**: TruffleHog v3 scans all commits
2. **Pre-commit Hooks**: Security checks before every commit
3. **CI/CD Security**: Automated scanning in GitHub Actions
4. **Safe Defaults**: Protection mode prevents aggressive killing
5. **Audit Logging**: All actions are logged

See [SECURITY.md](SECURITY.md) for details.

## Development

### Setup Development Environment

```bash
# Clone and setup
git clone https://github.com/Emasoft/process_killer.git
cd process_killer

# Install with dev dependencies
uv sync
uv pip install -e ".[dev]"

# Install pre-commit hooks
uv run pre-commit install

# Run tests
uv run mypy process_killer.py
uv run ruff check .
uv run ruff format --check --line-length=320 .
uv run pytest
```

### Testing Memory Leaks

Create a test script:
```python
# memory_leak_test.py
import time

data = []
while True:
    data.append(b"x" * 5 * 1024 * 1024)  # 5MB per iteration
    time.sleep(1)
```

Run Process Killer in another terminal:
```bash
sudo process-killer --iterm-only --hunting-mode
```

## Versioning

This project uses [Semantic Versioning](https://semver.org/). The version is set by hand in the pull request of a release, see [CONTRIBUTING.md](CONTRIBUTING.md#release-process).
### Commit Message Format

Use conventional commits format:
```
<type>(<scope>): <subject>

[optional body]

[optional footer]
```

Examples:
- `feat: add memory threshold configuration`
- `fix: correct Docker container detection`
- `feat!: change CLI argument structure`

## Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

Key points:
- Fork and create feature branches
- Use conventional commit messages
- Run pre-commit hooks
- Add tests for new features
- Update documentation
- Follow Python code style (Ruff with line-length=320)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**WARNING: This is ALPHA software. Use at your own risk!**

Made with care for the macOS community

[Report Bug](https://github.com/Emasoft/process_killer/issues) · [Request Feature](https://github.com/Emasoft/process_killer/issues)

</div>
