# Revenant: context for Claude Code

Self-built system to control Vishwak's Windows Home laptop from his Android phone.
Cybersecurity resume project. Read `README.md` and `docs/` before changing anything.

## Parts

| Path | What | State |
|---|---|---|
| `agent/` | Python laptop agent (`python -m revenant run`, hidden: `pythonw -m revenant run`) | Working on real hardware, v0.5.0; ships as revenant.exe / revenant-agent.exe (agent/packaging) |
| `app/` | Web app (PWA), deployed with `npx vercel --prod` to https://revenant-link.vercel.app | Working |
| `android/` | Native Kotlin/Compose app | Builds and runs on the phone, v0.5.0. Each link stores its relay (self-hosting) |
| `relay/schema.sql` | Supabase project `revenant-relay` (ap-south-1): ciphertext mailboxes only | Live |
| `tests/e2e.py` | Agent loop vs phone-side JS: 38 checks, all passing | Run after any protocol change |
| `docs/` | PROTOCOL, THREAT_MODEL (incl. 0.2.1 security review), SCREEN_VIEW_SPEC, ANDROID_APP, ROADMAP | Keep in step with code |

Laptop config and keys: `%LOCALAPPDATA%\Revenant` (config.json, DPAPI identity.bin, audit.log). Never commit these.

## Protocol in one paragraph

QR pairing (one-time secret, six-digit SAS). X25519 + HKDF-SHA256 + AES-256-GCM envelopes,
Ed25519-signed commands with counter and expiry (max 13 h). Forward-secret sessions via
`session.open` (ephemeral X25519, keys in memory only). Only power ops, ping, link.revoke and
session.open work without a session (they must be queueable while the laptop sleeps).
Shell, files, telemetry and the record are session-only. Python, `app/proto.js` and
`android/protocol/Proto.kt` must stay byte-compatible.

## Facts learned on the real laptop

- Modern Standby only (S0 Low Power Idle, network disconnected). No S3. Sleep cuts Wi-Fi and
  freezes the agent; Windows ignores program wake timers (proven in audit log). Laptop is kept
  awake when plugged in; use Locked + screen off from the phone.
- Hostel Wi-Fi `M-VIT` has a captive portal, off 12am–5am. Agent re-runs
  `wifi_autoconnect.pyw` on portal detection (`portal_ssids: ["M-VIT"]`), fallback hotspot
  `Vishwak_Hotspot`.
- Remote login at the lock screen currently uses RustDesk (public servers). User wants it
  in-app eventually: see `docs/SCREEN_VIEW_SPEC.md` (Part B needs a reviewed Windows service).

## Next steps, in order

1. Get `android/` compiling in Android Studio; fix errors; pair and test.
2. Add Files and the RustDesk button to the Android app.
3. Screen view Part A from the spec, in the Android app.
4. Security alerts, clipboard sync, scheduled-task wake attempt, ESP32 wake dongle.

## Releases

Tag `vX.Y.Z` → `.github/workflows/release.yml` builds the zip + APK. See docs/RELEASING.md.
Pair links may carry `&r=<relay>&k=<key>` for self-hosted relays (docs/SELF_HOSTING.md).
Never commit `android/keystore.properties` or any `.jks`.

## Working rules the user asked for

- Save credits: run the test suite once at the end of a build, not after every step.
- Write files directly; the user deploys the web app himself with `npx vercel --prod`.
- Be honest about what was not tested on the real laptop or phone.
