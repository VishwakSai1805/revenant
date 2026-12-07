# Screen view and lock-screen access: architecture spec

Status: design only. Nothing here is built. It is written so it can be implemented
step by step, and so each step can be tested before the next.

## Goal

See and control the laptop's screen from the Revenant app, first while the laptop is
unlocked (Part A), then at the Windows lock screen (Part B), and then remove RustDesk.

## Why the existing relay cannot carry it

The relay is a polled mailbox: about one round trip per second, 120 kB per envelope.
That is fine for commands and 48 KiB file pieces and useless for video. Video needs a
direct, low-latency channel. The relay's job in this design is only signalling.

## Part A: unlocked screen view

### Components

| Component | Runs as | Job |
|---|---|---|
| Agent (exists) | The logged-in user | Signalling over the sealed session, policy, record |
| Capture helper (new) | The logged-in user, started by the agent on demand | Captures the desktop, encodes it, injects input |
| Phone client (new) | Native Android app | Decodes, displays, sends touch and keys |
| TURN relay (new, optional at first) | Small VPS | Carries the stream when a direct path fails |

### Transport: WebRTC

- **Video:** one H.264 track. Use the laptop's hardware encoder (Media Foundation /
  Quick Sync / NVENC) and fall back to software at a lower resolution.
- **Input:** one ordered, reliable data channel, phone to laptop.
- **Control:** one data channel for resolution changes, clipboard and keep-alive.
- **Encryption:** WebRTC's own DTLS-SRTP. Its certificate fingerprints are carried in
  the SDP, and the SDP travels inside the Revenant session, so the two ends
  authenticate each other with keys the relay and TURN server never see.

### Connection setup

1. Phone sends `screen.offer {sdp}` in the session (a new session-only operation).
2. Agent checks policy (see below), starts the capture helper, returns `{sdp}`.
3. ICE candidates are exchanged as `screen.ice` messages in both directions.
4. Try direct (STUN) first. Hostel Wi-Fi isolates clients and uses symmetric NAT, so
   expect direct to fail often; fall back to TURN. Budget for TURN from the start.
5. Either side sends `screen.stop`, or the data channel closes, and the helper exits.

### Capture and input on Windows

- **Capture:** Desktop Duplication API (DXGI). It gives changed regions and the cursor
  separately, which keeps bitrate low on a mostly static desktop.
- **Scaling:** downscale to the phone's long edge (about 1280 px) before encoding.
- **Rate:** 15 fps idle, up to 30 fps while input is arriving; drop to 1 fps when
  nothing changes.
- **Input:** `SendInput` for mouse and keyboard. Touch maps to an absolute pointer;
  two-finger drag scrolls; long-press is right click; the phone keyboard sends
  Unicode key events.
- A user-level helper cannot see or type on the lock screen or UAC prompts. When
  capture returns access-denied, show "Locked. Unlock at the laptop or use RustDesk."

### Policy and record

- `screen.offer` is session-only and never queued.
- One viewer at a time. A second offer replaces the first.
- Record `screen.start` and `screen.stop` with duration; never record frames.
- Show a persistent tray indicator on the laptop while a viewer is connected.
- Config: `screen_enabled`, `screen_max_fps`, `screen_max_edge`.

### Build order for Part A

1. Signalling operations in agent and app, tested with a fake peer in the test suite.
2. Capture helper that streams a test pattern, to prove the WebRTC path end to end.
3. Real capture at low resolution, view only.
4. Input.
5. TURN, then tuning.

## Part B: lock screen

### Why it is different

Windows draws the lock screen and UAC prompts on a separate, protected desktop owned
by the system. A program running as the user cannot capture it or send it input. This
is the protection that stops malware from typing into the login box, and Revenant must
not weaken it for anyone except the paired phone.

### Design

- A second component installed as a Windows service (one-time admin install).
- When a viewer is connected and the session is at the lock screen, the service
  starts the same capture helper on the protected desktop, with the least privilege
  that works, and stops it when the viewer disconnects or the desktop unlocks.
- The service does nothing on its own. It only acts on a request from the agent, and
  the agent only asks after a signed, session-bound `screen.offer` from the phone.
- The password is typed on the phone and delivered as ordinary key events over the
  encrypted input channel, straight to Windows' own login box. Revenant never stores
  it, logs it, or sees it as anything other than key presses in transit.

### Threats specific to Part B, and the rules that answer them

| Threat | Rule |
|---|---|
| Any local program asks the service for lock-screen access | The service accepts requests only over a pipe restricted to the agent's user and verifies a token minted per screen session |
| The service becomes a privilege-escalation path | It exposes exactly two verbs, start and stop the helper; no file, registry or command arguments |
| Someone at the phone gets in without the owner | Require a fingerprint on the phone before `screen.offer` while the laptop is locked |
| Keystrokes are captured on the way | They travel only inside DTLS on the data channel; input is never written to the record |
| The helper keeps running after the viewer leaves | The service kills it on disconnect, on unlock, and on a 60 second heartbeat timeout |

Part B should be reviewed line by line before it is installed, because it is the one
component that runs with more privilege than the user.

## What to verify on the real laptop at each step

| Step | Check |
|---|---|
| A2 | Test pattern visible on the phone on hostel Wi-Fi and on mobile data |
| A3 | Latency under about 300 ms on Wi-Fi; CPU use of the helper under about 15% |
| A4 | Typing, scrolling and right click land where expected at 100% and 150% display scaling |
| A5 | Works with the phone on mobile data and the laptop on hostel Wi-Fi |
| B | Lock, connect, type the Windows password, reach the desktop; helper gone after disconnect |
