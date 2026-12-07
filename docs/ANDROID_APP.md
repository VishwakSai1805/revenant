# Native Android app: design

Status: design only. The current phone app is a web app (PWA). This replaces it with a
native app that speaks the same protocol, so the laptop agent does not change.

## Why go native

| Need | Web app today | Native app |
|---|---|---|
| Private keys | Non-extractable in the browser, but the page's host is trusted | Android Keystore, hardware-backed (StrongBox where the phone has it) |
| Gate on dangerous commands | Press and hold | Fingerprint or device PIN (BiometricPrompt) |
| Work with no internet | No | Bluetooth LE channel to the laptop in the same room |
| Hotspot for the laptop | No | Turn on the hotspot the laptop falls back to |
| Alerts when the app is closed | No | Notifications |
| Screen view | Poor fit | Hardware video decode, proper touch handling |
| Trust in the code you run | Whatever the web host serves | A signed APK you built |

## Stack

- Kotlin, Jetpack Compose, single activity, minimum Android 9 (API 28).
- Coroutines and Flow; OkHttp for the relay; no third-party crypto beyond Tink or
  BouncyCastle if the platform lacks a primitive.
- Modules: `protocol` (pure Kotlin, no Android, mirrors `proto.js` and is tested
  against the same Python agent), `link` (relay polling, sessions, queueing), `keys`
  (Keystore), `ui`, and later `ble` and `screen`.

## Keys on Android

- **Ed25519 signing key:** Keystore-backed where the device supports it (Android 13+
  on many phones). Otherwise an Ed25519 key wrapped by a Keystore AES key that
  requires user authentication.
- **X25519 key:** same approach.
- Signing a dangerous command requires user authentication within the last few
  seconds, enforced by the Keystore, not by app logic.
- Session keys stay in memory, as now.
- Moving from the web app means pairing again; keys cannot be exported from the
  browser, which is the point.

## Screens

The visual language carries over from the web app: pale clinical surround, one dark
monitor, dot-matrix state word, depth ladder, hold to send.

1. **Pair:** scan the QR with the in-app camera, show the six-digit code, confirm.
2. **Pulse (home):** monitor with live trace and state; depth ladder; vitals. A
   fingerprint prompt replaces press-and-hold for shut down, restart and hibernate.
3. **Shell:** command history, a row of saved commands, copy output.
4. **Files:** browse shared folders, download to the phone, share-sheet target so any
   app can send a file to the laptop.
5. **Screen:** live view and control (see SCREEN_VIEW_SPEC.md).
6. **Record:** the chain view, plus a persistent warning if history ever changes.
7. **Link:** keys, session state, relay, unlink.
8. **Alerts:** failed logins, laptop left known Wi-Fi, queued command carried out.

Bottom navigation holds Pulse, Shell, Files, Screen and Record; Link and Alerts sit
behind the top bar.

## Background behaviour

- No constant polling when closed, to save battery. A lightweight periodic check
  (WorkManager, 15 minutes) fetches sealed events and raises notifications.
- A foreground service only while a screen session or file transfer is running.

## Bluetooth channel (after the core app)

The agent advertises a BLE service; the app writes the same sealed envelopes to it
that it would post to the relay. Nothing about the cryptography changes, so the relay,
BLE and any future transport are interchangeable.

## Build order

1. `protocol` module, passing the existing end-to-end suite with a Kotlin phone
   simulator in place of the JavaScript one.
2. Pairing, Pulse and power commands. At this point it replaces the web app.
3. Keystore-backed keys and the fingerprint gate.
4. Shell, Files, Record, Link.
5. Notifications.
6. Screen view, then Bluetooth.

## What cannot be decided from here

- Whether your phone's Keystore supports Ed25519 natively (depends on the model).
- Building and signing needs Android Studio on your laptop; I cannot compile an APK
  in my workspace.
