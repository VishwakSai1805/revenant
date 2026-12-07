# Roadmap

Ideas taken from existing tools, and what Revenant does differently with each.

| Borrowed from | Idea | Revenant's version | Status |
|---|---|---|---|
| KDE Connect | Shared clipboard, file transfer, run saved commands, phone as touchpad | Same features, but over the internet through the sealed relay, not only on one LAN | Next |
| KDE Connect | Find my device | Ring the laptop at full volume | Next |
| Microsoft Phone Link | Phone notifications on the PC | Needs the native Android app | Later |
| Prey | Geofence that reacts on its own | Wi-Fi fingerprint zones: lock if the laptop leaves known networks without the phone | Weekend 2 |
| Prey | Evidence report | Webcam photo, screenshot and nearby networks on failed login, sent sealed to the phone | Weekend 2 |
| Prey | Alarm that ignores mute, message on the lock screen | Same, triggered from the phone | Weekend 2 |
| Prey | Kill switch | Panic: lock, dismount encrypted volumes, hibernate | Weekend 2 |
| RustDesk | Self-hosted relay | Replace Supabase with your own relay server; the protocol does not change | Later |
| Tailscale | Device mesh keyed by identity, not network address | Already the model here; add more devices | Later |
| PiKVM | Control below the operating system | ESP32-S3 USB dongle: BLE command in, keystroke out, wakes a sleeping laptop | Hardware phase |
| Unified Remote | Presenter and media remote | Slide and media keys for project reviews | Next |

Not borrowed from anything:

- Depth ladder with honest state ("Silent" when the phone cannot know).
- Queued power commands with expiry; shell commands never queue.
- Record whose head the phone remembers, so a rewritten history is caught.
- Captive-portal watchdog and hotspot fallback for hostel Wi-Fi.

Build order from here:

1. Run the Windows-only paths on the real laptop and fix what breaks.
2. Wake check-ins (Task Scheduler wake timers) so "Awake" works on a silent laptop.
3. File pull and push, clipboard, screen view.
4. Security triggers from the table above.
5. Native Android app: hardware keystore, biometric gate, BLE offline channel, hotspot control.
6. Forward secrecy (Noise IK), own relay, ESP32 dongle.
