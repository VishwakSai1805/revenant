<div align="center">

# Revenant

**End-to-end encrypted remote control for your Windows laptop, from your Android phone.**

[![Release](https://img.shields.io/github/v/release/VishwakSai1805/revenant)](https://github.com/VishwakSai1805/revenant/releases/latest)
[![Build](https://img.shields.io/github/actions/workflow/status/VishwakSai1805/revenant/release.yml?label=build)](https://github.com/VishwakSai1805/revenant/actions)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Windows%2010%2F11%20%7C%20Android%2011%2B-555)

</div>

Revenant pairs a phone with a laptop and lets the phone lock it, shut it down, browse its
files, view its screen and get alerted when someone tries to break in, from any network.
Every message is encrypted and signed on the device that sends it. The relay that carries
traffic between the two stores only sealed envelopes: it cannot read commands, forge them or
replay them.

## Contents

- [Features](#features)
- [Security design](#security-design)
- [Installation](#installation)
- [Configuration](#configuration)
- [Command-line reference](#command-line-reference)
- [Self-hosting the relay](#self-hosting-the-relay)
- [Limitations](#limitations)
- [Development](#development)
- [Documentation](#documentation)
- [License](#license)

## Features

| | |
|---|---|
| **Pairing** | Scan a QR code on the laptop and confirm a six-digit code on both screens. No accounts, no passwords. |
| **Power** | Lock, sleep, hibernate, shut down, restart, turn the screen off, cancel a pending shutdown. |
| **Offline queueing** | Power commands sent while the laptop is offline are delivered when it reconnects, up to 12 hours later. |
| **Vitals** | Battery, CPU, memory, disk, Wi-Fi network, uptime and top processes. |
| **Files** | Browse Desktop, Documents and Downloads; download to the phone; upload to an inbox folder. |
| **Clipboard** | Send text to the laptop's clipboard or read it from the phone. |
| **Screen** | View and control the unlocked desktop. |
| **Shell** | Run PowerShell commands with a persistent working directory. |
| **Alerts** | Failed sign-in at the lock screen (with an optional webcam photo), USB drive inserted, unknown Wi-Fi joined. |
| **Audit record** | A hash-chained log of every command and every rejected message, independently verified by the phone. |
| **Tray icon** | Shows Revenant is running; view recent activity, pause remote control or quit from the taskbar. |

## Security design

```mermaid
flowchart LR
    P["Android app<br/>keys in Android Keystore"] -- "sealed, signed envelopes" --> R[("Relay<br/>ciphertext only")]
    R -- "sealed, signed envelopes" --> A["Windows agent<br/>keys sealed with DPAPI"]
    A -- "sealed replies" --> R --> P
```

- **Pairing:** the QR code carries the laptop's public keys and a one-time secret. A six-digit
  short authentication string, derived from both devices' keys, defeats a swapped code.
- **Encryption:** X25519 key agreement, HKDF-SHA256 key derivation, AES-256-GCM envelopes.
- **Authentication:** every command is signed with Ed25519 and carries a monotonic counter and
  an expiry (at most 13 hours), so replayed, reordered or stale commands are refused.
- **Forward secrecy:** interactive features (shell, files, screen, clipboard) run inside
  sessions keyed by fresh ephemeral X25519 keys that are never written to disk.
- **Least privilege offline:** without a session, the laptop accepts only power commands,
  ping and unlink, which is what must work while it is asleep.
- **Key storage:** private keys are protected by Windows DPAPI on the laptop and wrapped by an
  Android Keystore key behind biometric unlock on the phone.
- **Tamper evidence:** the audit log is a hash chain; the phone remembers the last head it saw
  and flags any rewrite.

The full protocol is in [docs/PROTOCOL.md](docs/PROTOCOL.md) and the threat model, including
what Revenant does **not** protect against, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

> Revenant is a personal project and has not had an independent security audit. It collects no
> analytics; see [PRIVACY.md](PRIVACY.md) for exactly what is stored and where.

## Installation

**Requirements:** Windows 10 or 11 on the laptop, Android 11 or later on the phone.

1. Download `revenant-windows.zip` and `revenant.apk` from the
   [latest release](https://github.com/VishwakSai1805/revenant/releases/latest).
   Verify them against `SHA256SUMS.txt`:
   ```powershell
   Get-FileHash .\revenant-windows.zip -Algorithm SHA256
   ```
2. **Phone:** install `revenant.apk`, allowing installation from your browser when prompted.
3. **Laptop:** extract the zip to a permanent folder, such as `%LOCALAPPDATA%\Programs\Revenant`,
   open a terminal there and run:
   ```powershell
   .\revenant.exe pair
   ```
   The executables are not code-signed, so SmartScreen may show a warning. Choose
   **More info → Run anyway** after verifying the checksum.
4. In the phone app, tap **Scan the laptop's code**, confirm that both screens show the same
   six digits, and accept.
5. Answer the two setup questions in the terminal:
   - **Run in the background and start at sign-in:** recommended. The agent moves to the
     background and you can close the terminal.
   - **Wrong-password alerts:** Windows asks for administrator permission once, to turn on
     sign-in auditing. Webcam photos are captured only for failures at the lock screen and stay
     on the laptop until requested from the phone over an encrypted session.

Both can be changed later with `revenant autostart on|off` and, from an administrator
terminal, `revenant alerts-setup`.

## Configuration

Settings are stored in `%LOCALAPPDATA%\Revenant\config.json`, created on first run. Restart
the agent after editing.

| Key | Default | Description |
|---|---|---|
| `known_ssids` | `[]` | Wi-Fi networks that never trigger an unknown-network alert. |
| `lock_on_unknown_wifi` | `false` | Lock the laptop when it joins an unknown network. |
| `alerts` | all on | Switch `failed_login`, `usb`, `wifi` and `photo` (webcam capture) individually. |
| `alerts_enabled` | `true` | Master switch for all alerts. |
| `screen_enabled` | `true` | Allow screen viewing and control. |
| `tray` | `true` | Show the icon near the clock. |
| `file_roots` | Desktop, Documents, Downloads | Folders the phone may browse. |
| `file_inbox` | `Downloads\Revenant` | Where files sent from the phone are saved. |
| `file_max_mb` | `25` | Largest file transferable in either direction. |
| `relay_url`, `relay_key` | shared relay | Point the agent at a self-hosted relay. |

## Command-line reference

```
revenant pair              pair a phone (opens a page with the QR code)
revenant run               run the agent in the foreground
revenant status            show link state, settings and audit integrity
revenant audit -n 30       verify the audit record and print the newest entries
revenant unpair            forget the phone and delete the relay mailbox
revenant autostart on|off  start the agent at sign-in
revenant alerts-setup      enable failed sign-in alerts (administrator)
```

`revenant-agent.exe` is the same agent without a console window; it is what autostart launches.

### Uninstalling

```powershell
.\revenant.exe autostart off
.\revenant.exe unpair
Unregister-ScheduledTask -TaskPath '\Revenant\' -TaskName FailedSignIn   # only if alerts-setup was run; elevated
```

Then delete the program folder and `%LOCALAPPDATA%\Revenant`.

## Self-hosting the relay

By default, devices communicate through a shared Supabase relay. It never sees keys or
plaintext, but it does see mailbox identifiers, message sizes and timing. To keep that metadata
in your own account, deploy [`relay/schema.sql`](relay/schema.sql) to a free Supabase project
and set `relay_url` and `relay_key`. The pairing code carries the relay address to the phone,
so no app changes are needed. See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

## Limitations

- **Waking from sleep.** Laptops that use Modern Standby disconnect from Wi-Fi in sleep and
  ignore wake timers, so they cannot be woken remotely. Leave the laptop awake on power and use
  **Lock** and **Screen off** instead.
- **Lock screen.** Screen view works on the unlocked desktop only. To sign in remotely, use
  [RustDesk](https://rustdesk.com); the app links to it.
- **Web client.** The web app at revenant-link.vercel.app supports the shared relay only.

## Development

```
agent/     Windows agent (Python); packaging/ builds the executables
android/   Android app (Kotlin, Jetpack Compose)
app/       Web client (static PWA)
relay/     Relay schema (Supabase / PostgreSQL)
docs/      Protocol, threat model, design specs
tests/     End-to-end protocol tests
```

**Agent**, Python 3.10 or later:

```powershell
cd agent
pip install -e ".[photo]"
python -m revenant pair
```

**Executables:** `powershell -ExecutionPolicy Bypass -File agent\packaging\build.ps1`

**Android app:** open `android/` in Android Studio. See [android/README.md](android/README.md).

**Tests:** run `python tests/e2e.py` (requires Node.js 20+). The suite drives the real agent loop
against the phone-side protocol implementation through an in-memory relay, covering pairing,
replay, expiry, tampering, forged signatures, forward-secret sessions, file transfer, audit
verification and revocation. The Python, JavaScript and Kotlin protocol implementations are
kept byte-compatible.

**Releases** are built and published by GitHub Actions when a `v*` tag is pushed. See
[docs/RELEASING.md](docs/RELEASING.md).

## Documentation

| Document | Contents |
|---|---|
| [PROTOCOL.md](docs/PROTOCOL.md) | Wire format, key schedule, pairing and session handshake |
| [THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, adversaries, mitigations and security reviews |
| [PRIVACY.md](PRIVACY.md) | Everything Revenant stores, and where it goes |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |
| [SELF_HOSTING.md](docs/SELF_HOSTING.md) | Running your own relay |
| [RELEASING.md](docs/RELEASING.md) | Signing keys and the release process |
| [ROADMAP.md](docs/ROADMAP.md) | Planned work |

## License

Released under the [MIT License](LICENSE). Bundled fonts are licensed under the SIL Open Font
License.
