```
██╗   ██╗ ██████╗ ██╗  ██╗ ██████╗██████╗ ██╗   ██╗██████╗ ████████╗
██║   ██║██╔═══██╗╚██╗██╔╝██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝
██║   ██║██║   ██║ ╚███╔╝ ██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║
╚██╗ ██╔╝██║   ██║ ██╔██╗ ██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║
 ╚████╔╝ ╚██████╔╝██╔╝ ██╗╚██████╗██║  ██║   ██║   ██║        ██║
  ╚═══╝   ╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝
   S E C U R E   C O M M U N I C A T I O N   P R O T O C O L
```

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

End-to-end encrypted text over sound waves.

---

## Overview

VoxCrypt turns any pair of speakers and microphones into an end-to-end encrypted messaging channel. Instead of TCP sockets or Bluetooth, it uses **ggwave** to encode data into short audio waveforms that travel over the air — or through a phone/VoIP call.

On top of this acoustic transport, VoxCrypt laographic protocol: **X25519 Diffie-Hellman** key exchange with a **commit-reveal** pattern, **AES-256-GCM** authenticated encryption, and a human-verifiable **Short Authentication String (SAS)** to detect active man-in-the-middle attacks.

The result is a portable, network-independent secure channel that works in the same room (including near-ultrasonic "supersonic" mode) or remotely over any audio path that can carry the tones.

---

## Features

with 256-bit keys derived from X25519 DH.
- **Commit-reveal key exchange** — prevents key substitution on noisy acoustic links.
- **SAS voice verification** — both sides display a 6-digit code derived from the shared secret; reading it aloud detects active MITM attacks (similar to ZRTP).
- **Automatic retries and ACKs** — messages are retried up to a configurable limit until an authenticated ACK is received.
- **Nonce safety** — every retry fed.
- **Three transmission modes** — Remote (phone/VoIP), Proximity (same room), and Supersonic (near-ultrasonic).
- **Interactive terminal UI** — Rich-powered setup wizard for device and mode selection, then a real-time chat prompt with background receive.
- **Cross-platform** — macOS, Linux, and Windows (with PortAudio installed).
- **Modular architecture** — the `crypto/` package is fully independent from audio transport and UI.

---

## How It Works

### Handshake: Commit-Reveal + SAS

```text
itiator)                      Device B (Responder)
─────────────────────                     ────────────────────
Generate (pk_a, sk_a), random_a
commitment = SHA256(pk_a ‖ random_a)
         ── HANDSHAKE_COMMITMENT ──>
                                          Store commitment
                                          Generate (pk_b, sk_b)
         <── HANDSHAKE_PK (pk_b) ──
Derive shared secret
session_key, SAS = KDF(shared_secret)
reveal = pk_a ‖ random_a
         ── HANDSHAKE_REVEAL ──>
                            Verify SHA256(pk_a ‖ random_a) == commitment
                                          session_key, SAS = KDF(shared_secret)
```

Both sides display a **6-digit SAS**. If the codes match when read aloud, the session key is trusted. If they differ, the app aborts as a likely MITM.

### Encrypted Message Flow

```text
User input
    │
    ▼
AES-256-GCM  ──>  Frame (ENCRYPTED_DATA)  ──>  Base64  ──>  ggwave.encode()  ──>  Audio
```

```text
Audio  ──>  ggwave.decode()  ──>  Base64 decode  ──>  Frame decode  ──>  AES-GCM decrypt  ──>  Plaintext
```

---

## Security Model

### What VoxCrypt protects against

- **Passive eavesdroppers** — all post-handshake data is AES-256-GCM encrypted.
- **Active MITM on the acoustic path** — commit-reveal prevents free key substitution; SAS verification ensures both parties share the same DH output.
- **Ciphertext tampering** — AES-GCM provides integrity and authenticity; invalid tags cause frames to be dropped.
 fresh random nonce; retries re-encrypt from scratch.
- **Plaintext injection after handshake** — once a session is active, unauthenticated plaintext frames are ignored.

### What VoxCrypt does not protect against

- **Compromised endpoints** — malware with device access can read decrypted messages or capture keys.
- **Side-channel leaks** — no defense against timing attacks or OS-level audio logging.
- **Metadata** — observers can tell that two devices are communicating t read content.
- **Replay by a peer with the session key** — only the last message ID is deduplicated per session.

---

## Getting Started

### Prerequisites

- **Python 3.10+**
- **PortAudio** (required by PyAudio):

| Platform | Command |
|---|---|
| macOS | `brew install portaudio` |
| Ubuntu / Debian | `sudo apt-get install portaudio19-dev` |
| Fedora / RHEL | `sudo dnf install portaudio-devel` |
udio wheel that bundles it |

- Working speakers and microphone on each device (or a phone/VoIP app to carry audio between devices).

### Installation

```bash
# Clone the repository
git clone https://github.com/gabenotgave/VoxCrypt.git
cd VoxCrypt

# Create and activate a virtual environment (recommended)
python -m venv .venv

# macOS / Linux
source .venv/bin/activate

# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### Running the App

On **each device** (or terminal instance):

```bash
python main.py
```

You'll see the VoxCrypt banner and enter the setup wizard.

---

## Usage

### 1. Setup Wizard

On startup, VoxCrypt walks you through:

1. **Username** — choose a display name for this device (e.g. "Alice", "Bob").
2. **Speaker (Output Device)** — select from a numbered list.
3. **Microphone (Input Device)** — select the microphone to capture incoming waveforms.
4. **Transmission Mode**:
   - `1` — **Remote (Phone/VoIP)**: most robust, slower audible tones tuned for compressed channels.
   - `2` — **Proximity (Local)**: fast audible mode for same-room devices.
   - `3` — **Supersonic (Local)**: near-ultrasonic fastest mode; requires decent speakers/mics.

### 2. Key Exchange

1. Both sides see a **KEY EXCHANGE** prompt.
2. One side presses `I` to initiate; the other waits.
3. Commitment, `pk_b`, and reveal frames are exchanged over audio.
4. Both sides derive the same AES-256 key and display a **6-digit verification code**.
5. Read the code alom:
   - `y` — codes match → session established.
   - `n` — codes differ → session aborted (possible MITM).

### 3. Chat Session

- Type a message and press **Enter** to send.
- The app encrypts, frames, base64-encodes, and plays the waveform.
- The receiver decodes, decrypts, and prints the message.
- Status messages indicate delivery: `'hello' Delivered`, `No ACK. Retrying...`, `Failed to send`.
- Press **Ctrl-C** or **Ctrl-D** to exit.

---

## Running Tests

```bash
python -m pytest tests/ -v
```

uns unit tests for symmetric crypto, key exchange, framing, and handshake orchestration.

---

## Project Structure

```text
VoxCrypt/
├── app/
│   ├── VoxCryptApp.py        # Main CLI app and Rich-based UI
│   ├── Sender.py             # Message sending, retry loop, ACK handling
│   ├── Receiver.py           # Audio capture, ggwave decode, frame routing
│   └── utils.py              # Audio device enumeration, stdout/stderr suppression
├── crypto/
│   ├── symmetric.py      
│   ├── keyexchange.py        # X25519 + commitment + SAS derivation
│   ├── framing.py            # Wire format encoding/decoding
│   └── errors.py             # Custom exception hierarchy
├── transport/
│   └── handshake.py          # Handshake coordinator (bridges crypto & transport)
├── tests/
│   ├── test_symmetric.py
│   ├── test_keyexchange.py
│   ├── test_framing.py
│   └── test_handshake.py
├── main.py                   # Entry point
└── requirements.txt
```

---

## Transmission Modes

| Mode | ggwave Profile | Best For |
|---|---|---|
| Remote (Phone/VoIP) | Normal audible | Lossy/band-limited channels like phone calls |
| Proximity (Local) | Fastest audible | Same-room devices that can tolerate brief chirps |
| Supersonic (Local) | Near-ultrasonic | Close-range devices with capable audio hardware |

---

## Roadmap

- [ ] Encrypted keystore for long-term key storage (at-rest protection)
- [ ] Stronger replay protection (nonce-seen or message-ID cache per session)
- [ ] Key expiration and rotation for long-running sessions
- [ ] GUI frontend (desktop or web-based)
- [ ] Pre-shared key mode for proximity (e.g., QR-code pairing)

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

## License

VoxCrypt is released under the [MIT License](LICENSE).

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

End-to-end encrypted text over sound waves.

---

## Overview

VoxCrypt turns any pair of speakers and microphones into an end-to-end encrypted messaging channel. Instead of TCP sockets or Bluetooth, it uses **ggwave** to encode data into short audio waveforms that travel over the air — or through a phone/VoIP call.

On top of this acoustic transport, VoxCrypt layers a modern cryptographic protocol: **X25519 Diffie-Hellman** key exchange with a **commit-reveal** pattern, **AES-256-GCM** authenticated encryption, and a human-verifiable **Short Authentication String (SAS)** to detect active man-in-the-middle attacks.

The result is a portable, network-independent secure channel that works in the same room (including near-ultrasonic "supersonic" mode) or remotely over any audio path that can carry the tones.

---

## Features

- **End-to-end encrypted acoustic messaging** — AES-256-GCM with 256-bit keys derived from X25519 DH.
- **Commit-reveal key exchange** — prevents key substitution on noisy acoustic links.
- **SAS voice verification** — both sides display a 6-digit code derived from the shared secret; reading it aloud detects active MITM attacks (similar to ZRTP).
- **Automatic retries and ACKs** — messages are retried up to a configurable limit until an authenticated ACK is received.
- **Nonce safety** — every retry fully re-encrypts with a fresh AES-GCM nonce; nonces are never reused.
- **Three transmission modes** — Remote (phone/VoIP), Proximity (same room), and Supersonic (near-ultrasonic).
- **Interactive terminal UI** — Rich-powered setup wizard for device and mode selection, then a real-time chat prompt with background receive.
- **Cross-platform** — macOS, Linux, and Windows (with PortAudio installed).
- **Modular architecture** — the `crypto/` package is fully independent from audio transport and UI.

---

## How It Works

### Handshake: Commit-Reveal + SAS

```text
Device A (Initiator)                      Device B (Responder)
─────────────────────                     ────────────────────
Generate (pk_a, sk_a), random_a
commitment = SHA256(pk_a || random_a)
         ── HANDSHAKE_COMMITMENT ──>
                                          Store commitment
                                          Generate (pk_b, sk_b)
         <── HANDSHAKE_PK (pk_b) ──
Derive shared secret
session_key, SAS = KDF(shared_secret)
reveal = pk_a || random_a
         ── HANDSHAKE_REVEAL ──>
                                          Verify SHA256(pk_a || random_a) == commitment
                                          session_key, SAS = KDF(shared_secret)
```

Both sides display a **6-digit SAS**. If the codes match when read aloud, the session key is trusted. If they differ, the app aborts as a likely MITM.

### Encrypted Message Flow

```text
User input
    |
    v
AES-256-GCM  -->  Frame (ENCRYPTED_DATA)  -->  Base64  -->  ggwave.encode()  -->  Audio
```

```text
Audio  -->  ggwave.decode()  -->  Base64 decode  -->  Frame decode  -->  AES-GCM decrypt  -->  Plaintext
```

---

## Security Model

### What VoxCrypt protects against

- **Passive eavesdroppers** — all post-handshake data is AES-256-GCM encrypted.
- **Active MITM on the acoustic path** — commit-reveal prevents free key substitution; SAS verification ensures both parties share the same DH output.
- **Ciphertext tampering** — AES-GCM provides integrity and authenticity; invalid tags cause frames to be dropped.
- **Nonce reuse** — every encryption call generates a fresh random nonce; retries re-encrypt from scratch.
- **Plaintext injection after handshake** — once a session is active, unauthenticated plaintext frames are ignored.

### What VoxCrypt does not protect against

- **Compromised endpoints** — malware with device access can read decrypted messages or capture keys.
- **Side-channel leaks** — no defense against timing attacks or OS-level audio logging.
- **Metadata** — observers can tell that two devices are communicating and roughly when, even if they cannot read content.
- **Replay by a peer with the session key** — only the last message ID is deduplicated per session.

---

## Getting Started

### Prerequisites

- **Python 3.10+**
- **PortAudio** (required by PyAudio):

| Platform | Command |
|---|---|
| macOS | `brew install portaudio` |
| Ubuntu / Debian | `sudo apt-get install portaudio19-dev` |
| Fedora / RHEL | `sudo dnf install portaudio-devel` |
| Windows | Install via the [official PortAudio binaries](http://www.portaudio.com/download.html) or use a PyAudio wheel that bundles it |

- Working speakers and microphone on each device (or a phone/VoIP app to carry audio between devices).

### Installation

```bash
# Clone the repository
git clone https://github.com/gabenotgave/VoxCrypt.git
cd VoxCrypt

# Create and activate a virtual environment (recommended)
python -m venv .venv

# macOS / Linux
source .venv/bin/activate

# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Windows (Command Prompt)
.venv\Scripts\activate.bat

# Install dependencies
pip install -r requirements.txt
```

### Running the App

On **each device** (or terminal instance):

```bash
python main.py
```

You'll see the VoxCrypt banner and enter the setup wizard.

---

## Usage

### 1. Setup Wizard

On startup, VoxCrypt walks you through:

1. **Username** — choose a display name for this device (e.g. "Alice", "Bob").
2. **Speaker (Output Device)** — select from a numbered list.
3. **Microphone (Input Device)** — select the microphone to capture incoming waveforms.
4. **Transmission Mode**:
   - `1` — **Remote (Phone/VoIP)**: most robust, slower audible tones tuned for compressed channels.
   - `2` — **Proximity (Local)**: fast audible mode for same-room devices.
   - `3` — **Supersonic (Local)**: near-ultrasonic fastest mode; requires decent speakers/mics.

### 2. Key Exchange

1. Both sides see a **KEY EXCHANGE** prompt.
2. One side presses `I` to initiate; the other waits.
3. Commitment, `pk_b`, and reveal frames are exchanged over audio.
4. Both sides derive the same AES-256 key and display a **6-digit verification code**.
5. Read the code aloud and confirm:
   - `y` — codes match → session established.
   - `n` — codes differ → session aborted (possible MITM).

### 3. Chat Session

- Type a message and press **Enter** to send.
- The app encrypts, frames, base64-encodes, and plays the waveform.
- The receiver decodes, decrypts, and prints the message.
- Status messages indicate delivery: `'hello' Delivered`, `No ACK. Retrying...`, `Failed to send`.
- Press **Ctrl-C** or **Ctrl-D** to exit.

---

## Running Tests

```bash
python -m pytest tests/ -v
```

This runs unit tests for symmetric crypto, key exchange, framing, and handshake orchestration.

---

## Project Structure

```text
VoxCrypt/
├── app/
│   ├── VoxCryptApp.py        # Main CLI app and Rich-based UI
│   ├── Sender.py             # Message sending, retry loop, ACK handling
│   ├── Receiver.py           # Audio capture, ggwave decode, frame routing
│   └── utils.py              # Audio device enumeration, stdout/stderr suppression
├── crypto/
│   ├── symmetric.py          # AES-256-GCM encrypt/decrypt
│   ├── keyexchange.py        # X25519 + commitment + SAS derivation
│   ├── framing.py            # Wire format encoding/decoding
│   └── errors.py             # Custom exception hierarchy
├── transport/
│   └── handshake.py          # Handshake coordinator (bridges crypto & transport)
├── tests/
│   ├── test_symmetric.py
│   ├── test_keyexchange.py
│   ├── test_framing.py
│   └── test_handshake.py
├── main.py                   # Entry point
└── requirements.txt
```

---

## Transmission Modes

| Mode | Best For |
|---|---|
| Remote (Phone/VoIP) | Lossy/band-limited channels like phone calls or VoIP |
| Proximity (Local) | Same-room devices that can tolerate brief audible chirps |
| Supersonic (Local) | Close-range devices with capable audio hardware; fastest throughput |

---

## Roadmap

- [ ] Encrypted keystore for long-term key storage (at-rest protection)
- [ ] Stronger replay protection (nonce-seen or message-ID cache per session)
- [ ] Key expiration and rotation for long-running sessions
- [ ] GUI frontend (desktop or web-based)
- [ ] Pre-shared key mode for proximity (e.g., QR-code pairing)

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

## License

VoxCrypt is released under the [MIT License](LICENSE).
