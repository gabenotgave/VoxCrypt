# Contributing to VoxCrypt

Thanks for your interest in contributing. Here's everything you need to get started.

---

## Getting Started

1. **Fork** the repository on GitHub.
2. **Clone** your fork locally:

   ```bash
   git clone https://github.com/your-username/VoxCrypt.git
   cd VoxCrypt
   ```

3. **Create a virtual environment** and install dependencies:

   ```bash
   python -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```

4. **Create a feature branch**:

   ```bash
   git checkout -b feature/my-change
   ```

---

## Making Changes

- Keep changes focused and minimal — one logical change per PR.
- Add or update tests for any new behavior in `tests/`.
- Follow the existing code style (PEP 8, type hints where present).
- Document public functions and classes with docstrings.

### Project Layout

```text
app/          # CLI app, sender, receiver, audio utilities
crypto/       # Pure crypto logic (no audio/UI dependencies)
transport/    # Handshake coordinator bridging crypto and transport
tests/        # pytest test suite
main.py       # Entry point
```

The `crypto/` package is intentionally isolated — keep it free of audio, UI, or transport imports.

---

## Running Tests

```bash
python -m pytest tests/ -v
```

All tests must pass before opening a PR.

---

## Submitting a Pull Request

1. Push your branch to your fork.
2. Open a Pull Request against `main`.
3. Fill in the PR description: what changed, why, and any trade-offs.
4. A maintainer will review and may request changes.

---

## Reporting Bugs

Open a GitHub Issue with:
- A clear description of the problem.
- Steps to reproduce.
- Your OS, Python version, and relevant hardware (audio devices, if applicable).

---

## Security Issues

Please **do not** open a public issue for security vulnerabilities. Instead, contact the maintainer directly via GitHub or email before disclosing publicly.

---

## Code of Conduct

Be respectful and constructive. Contributions of all experience levels are welcome.
