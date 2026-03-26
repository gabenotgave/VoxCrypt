# AGENTS.md — VoxCrypt

This file provides guidance for AI coding agents (e.g. Kiro, Copilot, Claude, Codex) working in this repository.

---

## Project Summary

VoxCrypt is a Python CLI application that provides end-to-end encrypted messaging over acoustic channels using ggwave for audio transport, X25519 for key exchange, and AES-256-GCM for symmetric encryption.

---

## Repository Layout

```text
app/          # CLI app, sender, receiver, audio utilities
crypto/       # Pure cryptographic logic — no audio or UI dependencies
transport/    # Handshake coordinator bridging crypto and transport layers
tests/        # pytest test suite
main.py       # Entry point (run with: python main.py)
```

---

## Key Constraints

- **`crypto/` must stay pure.** It must not import from `app/`, `transport/`, `ggwave`, `pyaudio`, or any UI library. It is independently testable.
- **`transport/` may import from `crypto/` only.** It must not import from `app/`.
- **`app/` imports from both `crypto/` and `transport/`.**
- All files in `app/` add the project root to `sys.path` at the top so that `crypto/` and `transport/` are importable regardless of working directory.

---

## Running the App

```bash
python main.py
```

Do not run `app/VoxCryptApp.py` directly — use `main.py` from the project root.

---

## Running Tests

```bash
python -m pytest tests/ -v
```

Tests only cover `crypto/` and `transport/`. There are no tests for `app/` (audio hardware required).

---

## Cryptographic Protocol

The handshake is a 3-message commit-reveal X25519 exchange:

1. Initiator sends `SHA256(pk_a || random_a)` (commitment).
2. Responder sends `pk_b`.
3. Initiator sends `pk_a || random_a` (reveal).
4. Responder verifies the commitment, both sides derive `session_key` and `SAS` via HKDF.

Do not modify the wire format constants in `crypto/framing.py` without updating all tests and the protocol version byte in `crypto/symmetric.py`.

---

## Wire Format

Frames are: `[type: 1B] [payload: variable]`

Binary frames are base64-encoded before being passed to ggwave (which expects strings).

Frame type constants are defined in `crypto/framing.py` as `FrameType` (IntEnum). Do not renumber them — they are part of the on-wire protocol.

---

## Nonce and Key Safety

- `crypto/symmetric.py` generates a fresh `os.urandom(12)` nonce on every `encrypt()` call.
- Retries in `app/Sender.py` call `_transmit()` again, which calls `encrypt()` again — so nonces are never reused across retries.
- Do not cache or reuse nonces.

---

## Dependencies

All dependencies are pinned in `requirements.txt`. Do not upgrade pinned versions without testing, especially `ggwave`, `cryptography`, and `PyAudio`, as these interact with native audio and crypto libraries.

---

## What to Avoid

- Do not add network sockets, HTTP clients, or cloud dependencies — the acoustic transport is intentional.
- Do not store session keys or plaintext to disk.
- Do not log decrypted message content.
- Do not bypass the SAS verification step in `app/VoxCryptApp.py`.
