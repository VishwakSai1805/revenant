# Revenant

Control your own laptop from your phone, through a relay that cannot read or forge anything.

- Phone app: https://revenant-link.vercel.app (add it to your home screen)
- Demo with fake data: https://revenant-link.vercel.app/?demo
- Relay: Supabase project `revenant-relay` (stores ciphertext only)

## What works today

| Area | What it does |
|---|---|
| Pairing | QR code on the laptop, one-time secret, six-digit check on both screens |
| Power | Lock, sleep, hibernate, shut down, restart, screen off, cancel a pending shutdown |
| Queueing | A power command sent while the laptop is silent is delivered if it checks in within 12 hours |
| Vitals | Battery, processor, memory, disk, Wi-Fi network, uptime, busiest processes |
| Shell | One PowerShell command at a time, working directory remembered |
| Record | Hash-chained log of every command and every rejected envelope, re-checked on the phone |
| Network watchdog | Detects a captive sign-in page and re-runs your login script; tries fallback Wi-Fi profiles when offline |

## Set up the laptop (Windows, about five minutes)

```powershell
cd C:\Claude\Revenant\agent
pip install -e .
python -m revenant pair
```

`pair` opens a page with a QR code. Scan it with the phone camera, check that both
screens show the same six digits, and tap "The codes match". Leave the window open,
or make the agent start with Windows:

```powershell
python -m revenant autostart on
```

### Hostel Wi-Fi login

Edit `%LOCALAPPDATA%\Revenant\config.json`:

```json
"portal_command": "python C:\\path\\to\\your_wifi_login.py",
"fallback_ssids": ["YourPhoneHotspot"]
```

`portal_command` runs every time a sign-in page is detected, not only at startup.
`fallback_ssids` are saved Wi-Fi profiles tried in order once the network has been
unreachable for 45 seconds. Restart the agent after editing.

### Other commands

```
python -m revenant status       link state, settings, record integrity
python -m revenant audit -n 30  verify the record and print the newest entries
python -m revenant unpair       forget the phone and delete the relay mailbox
python -m revenant autostart off
```

## Tests

```
python tests/e2e.py
```

Runs the real agent loop against the phone-side JavaScript (`app/proto.js`) through an
in-memory relay: pairing, commands, replay, expiry, tampering, forged signatures,
forward-secret sessions, file transfer, record verification and revocation. Needs Node 20 or newer. 35 checks.

## Layout

```
agent/     Python agent for the laptop
app/       Phone app (static PWA, no build step), deployed to Vercel
relay/     SQL for the Supabase relay
docs/      Threat model, protocol, roadmap
tests/     End-to-end protocol test
```

## Not yet tested on real hardware

The protocol, agent loop and phone app are tested. The Windows-only calls (lock, sleep,
hibernate, shutdown, DPAPI key storage, autostart, `netsh`) were written against the
documented APIs but have not been run on a Windows machine yet. Test them one at a
time, starting with lock.
