# Revenant for Android

Native Android client. Same protocol and the same laptop agent as the web app, so
nothing changes on the laptop.

## Build and install

1. Install Android Studio.
2. File → Open → this `android` folder. Let it sync; accept any offer to add the
   Gradle wrapper or upgrade the Android Gradle Plugin.
3. On the phone: Settings → About phone → tap Build number seven times, then
   Developer options → USB debugging on. Connect by USB.
4. Press Run. The app installs and opens.

## First run

The keys in the web app cannot be moved (that is the point of them), so pair again:
run `python -m revenant pair` on the laptop and use "Scan the laptop's code" in the app.
This replaces the web app's link; the web app will stop being accepted.

## What is in it

| Screen | Does |
|---|---|
| Pair | In-app QR scanner, six-digit check |
| Pulse | Live trace, depth ladder, vitals, busiest processes |
| Shell | PowerShell commands, working directory kept |
| Record | Hash chain re-checked on the phone |
| Files | Browse shared folders, download, send a file to the laptop |
| Link | Fingerprints, session state, unlink |

Hibernate, shut down, restart and unlink ask for your fingerprint or PIN first.
Private keys are encrypted with a key held in the Android Keystore. Session keys are
fresh per session and never stored.

Files (Downloads/Revenant on the phone) and the RustDesk hand-off are included.

## Tests

`protocol/` is plain Kotlin with no Android dependency. It was compiled and checked
against the Python agent (pairing key, session keys, six-digit code, envelopes in both
directions, signed commands, record chain): 12 of 12. The Android screens have not been
compiled, because the workspace has no Android SDK; expect to fix small compile errors
on first build.
