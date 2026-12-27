# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-27

### Features

- Slow down, then kill, processes that keep the CPU full for a long time
- End stray Node processes, leftovers of ended Claude Code sessions, and parents that pile up zombies
- Recognise AI models, and do not treat them as leaks, CPU hogs or strays
- `--exempt` protects processes by name, `--dry-run` only logs what would be done
- Restore everything that was slowed down when the tool stops, or at the next start after a crash

### Bug Fixes

- Memory pressure relief no longer spends seconds counting child processes before it acts
- Run the daemon with the priority it needs on a Mac that is full

## [1.1.1] - 2026-12-27

### Security

- A process name can no longer inject code into the notification script

### Bug Fixes

- Announce a critical leak only after the process was killed, and log a leaking process that could not be killed
- Log a container as killed only when Docker stopped it
- Do not keep protecting the process ID of a parent process that has exited
- Reject option values that make no sense, such as `--recent 0` or `--high 500`
- Do not remove the daemon file when the daemon cannot be stopped
- Report the daemon as started only when its process stays up
- With `--docker`, keep the variables that select the Docker engine when the daemon is installed
- Read container memory sizes in TiB

### Documentation

- Describe the manual release process and correct outdated instructions

## [1.1.0] - 2026-12-27

### Features

- The daemon keeps the options given with `--install-daemon`
- The tool never kills itself or the processes it was started from

### Bug Fixes

- `--history` now takes effect
- Protect the Dock, SystemUIServer, Spotlight and coreservicesd
- Log the measured growth rate of a killed process, not the threshold
- Show the notification for critical leaks
- Respect the cooldown for Docker containers
- Write the daemon log to the home folder of the user who installed it
- Handle reused process IDs
- Report the correct version when installed as a package
- Improve daemon management with proper error handling

### Dependencies

- Support psutil 7
- Update all other dependencies

### CI/CD

- Limit workflow permissions and pin all actions
- Replace safety with OSV-Scanner
- Replace the retired Intel Mac runner

## [1.0.1] - 2025-07-03

### Bug Fixes

- Clarify protection mode log message by @Emasoft

### Refactoring

- Improve startup log message formatting by @Emasoft

### Release

- Version 1.0.0 → 1.0.1 by @github-actions[bot]

## [1.0.0] - 2025-07-03

### Bug Fixes

- CI/CD workflow and code quality issues by @Emasoft
- Remove duplicate --fail flag in TruffleHog action by @Emasoft
- Install dev dependencies in CI for mypy and linting by @Emasoft
- Add --all-extras to code quality job dependencies by @Emasoft
- Use system Python for commitizen in CI by @Emasoft
- Correct commitizen bump command syntax by @Emasoft
- Remove major_version_zero flag for v1.0.0+ by @Emasoft

### Documentation

- Update module docstring header by @Emasoft
- Clarify conventional commit usage in versioning section by @Emasoft

### Features

- Add automatic semantic version bumping by @Emasoft

### Refactoring

- Replace black with ruff format using line-length=320 by @Emasoft

### Styling

- Apply ruff formatting by @Emasoft
