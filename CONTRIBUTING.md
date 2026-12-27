# Contributing to Process Killer

Thank you for your interest in contributing to Process Killer! This document provides guidelines and instructions for contributing.

## ⚠️ Important Notice

This project is in **EARLY ALPHA** stage. Expect breaking changes and instability.

## Code of Conduct

By participating in this project, you agree to abide by our Code of Conduct:

- Be respectful and inclusive
- Welcome newcomers and help them get started
- Focus on constructive criticism
- Respect differing viewpoints and experiences

## How to Contribute

### Reporting Bugs

Before creating bug reports, please check existing issues. When creating a bug report, include:

1. **Clear title and description**
2. **Steps to reproduce**
3. **Expected behavior**
4. **Actual behavior**
5. **System information** (macOS version, Python version, RAM size)
6. **Relevant logs** from `~/memory_leak_killer.log`

### Suggesting Enhancements

Enhancement suggestions are welcome! Please:

1. **Check existing issues** first
2. **Provide a clear use case**
3. **Explain the expected behavior**
4. **Consider backwards compatibility**

### Pull Requests

1. **Fork the repository**
2. **Create a feature branch** (`git checkout -b feature/amazing-feature`)
3. **Make your changes**
4. **Run pre-commit hooks** (automatic)
5. **Test thoroughly**
6. **Commit with clear messages**
7. **Push to your branch**
8. **Open a Pull Request**

## Development Setup

### Prerequisites

- macOS (Sonoma 14.x or later recommended)
- Python 3.10+ (3.12 recommended)
- uv (for dependency management)
- Docker (optional, for container monitoring features)

### Setup Instructions

1. **Clone the repository**
   ```bash
   git clone https://github.com/Emasoft/process_killer.git
   cd process_killer
   ```

2. **Install uv** (if not already installed)
   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```

3. **Install dependencies**
   ```bash
   uv sync
   ```

4. **Install pre-commit hooks**
   ```bash
   uv run pre-commit install
   uv run pre-commit install --hook-type pre-push
   ```

### Running Tests

```bash
# Type checking
uv run mypy process_killer.py

# Linting
uv run ruff check .
uv run ruff format --check --line-length=320 .

# Tests (they kill only processes they start themselves)
uv run pytest

# Import test
uv run python -c "import process_killer; print(process_killer.__version__)"

# CLI test
uv run python process_killer.py --help
```

### Security Checks

Before submitting, ensure:

1. **No secrets in code** (TruffleHog will check automatically)
2. **No hardcoded paths** (except system paths)
3. **Proper error handling**
4. **Safe subprocess calls**

## Coding Standards

### Python Style

- Follow PEP 8
- Use Ruff for formatting and linting (automatic via pre-commit)
- Type hints are required for all functions

### Commit Messages

**IMPORTANT**: This project uses conventional commits.

Follow conventional commits format:

```
type(scope): description

[optional body]

[optional footer]
```

Types and the version they call for:
- `!` after the type, as in `feat!:` → Major (X.0.0)
- `feat:` → Minor (0.X.0)
- `fix:`, `perf:`, `refactor:`, `style:`, `docs:`, `test:`, `build:`, `ci:`, `chore:` → Patch (0.0.X)

Examples:
```bash
# Breaking change (1.0.0 → 2.0.0)
git commit -m "feat!: remove deprecated --legacy flag"

# New feature (1.0.0 → 1.1.0)
git commit -m "feat: add support for Linux memory monitoring"

# Bug fix (1.0.0 → 1.0.1)
git commit -m "fix: correct memory calculation on M1 Macs"

# With scope
git commit -m "feat(docker): add container memory limit detection"
```

The `commit-msg` hook checks the format. Nothing is released automatically, see [Release Process](#release-process).

### Documentation

- Update README.md for user-facing changes
- Update CLAUDE.md for AI assistant guidance
- Add docstrings to all functions
- Include usage examples

## Testing Guidelines

### Manual Testing

Test your changes with:

1. **Protection mode** (default)
   ```bash
   sudo python process_killer.py
   ```

2. **Hunting mode** (aggressive)
   ```bash
   sudo python process_killer.py --hunting-mode
   ```

3. **iTerm-only mode** (safe testing)
   ```bash
   sudo python process_killer.py --iterm-only
   ```

4. **Docker mode** (if applicable)
   ```bash
   sudo python process_killer.py --docker
   ```

### Creating Test Scenarios

Use memory-consuming test scripts:

```python
# memory_hog.py - Test script for leak detection
import time

data = []
while True:
    data.append(b"x" * 5 * 1024 * 1024)  # 5MB per iteration
    time.sleep(1)
```

## Release Process

1. **Set the version** in the pull request: `uv run cz bump --files-only --increment PATCH` (or `MINOR`, `MAJOR`), then `uv lock`
2. **Write the entry** for the version in CHANGELOG.md
3. **Merge** the pull request
4. **Push an annotated tag** on the merged commit: `git tag -a v1.2.3 -m "v1.2.3"`, then `git push origin v1.2.3`
5. **GitHub Actions** tests and builds the package, then creates a draft release
6. **Publish** the draft release on GitHub

## Getting Help

- Check existing issues and discussions
- Read the documentation thoroughly
- Ask in discussions for general questions
- Create issues for bugs and features

## Recognition

Contributors will be recognized in:
- CONTRIBUTORS.md file
- Release notes
- Project README

Thank you for contributing to make Process Killer better! 🎉
