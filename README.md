# Revenant

Control your Windows laptop from your Android phone: power, files, clipboard, a live
view of the screen, a shell, and alerts when someone touches it. Everything between
the two devices is end-to-end encrypted and signed; the relay in the middle only ever
holds sealed envelopes it cannot read or forge.

## What it does

| Area | What it does |
|---|---|
| Pairing | Scan a code on the laptop, then check that both screens show the same six digits |
| Power | Lock, sleep, hibernate, shut down, restart, screen off, cancel a pending shutdown |
| Queueing | A power command sent while the laptop is offline runs when it next checks in (within 12 hours) |
| Vitals | Battery, processor, memory, disk, Wi-Fi network, uptime, busiest processes |
| Files | Browse Desktop, Documents and Downloads; download to the phone; send files to an inbox |
| Clipboard | Push text to the laptop's clipboard or pull it to the phone |
| Screen | View and control the unlocked desktop |
| Shell | One PowerShell command at a time, working directory remembered |
| Alerts | Wrong password at the lock screen (with an optional webcam photo), USB drive inserted, unknown Wi-Fi |
| Record | Hash-chained log of every command and every rejected envelope, re-checked on the phone |
| Network watchdog | Re-runs your Wi-Fi login script when a captive portal appears; falls back to saved networks |

## Install

You need a Windows 10 or 11 laptop and an Android 11+ phone.

1. From the [latest release](../../releases/latest), download `revenant-windows.zip` and
   `revenant.apk`. `SHA256SUMS.txt` lists their checksums.
2. **Phone:** open `revenant.apk` and allow installing from your browser when Android asks.
3. **Laptop:** unzip to a folder you'll keep, for example `C:\Program Files\Revenant` or
   `%LOCALAPPDATA%\Programs\Revenant`. Open a terminal in that folder and run:

   ```powershell
   .\revenant.exe pair
   ```

   Windows SmartScreen may warn that the app is unrecognised, because the builds are not
   code-signed. Choose **More info → Run anyway** only if the checksum matches the release.
4. A page with a code opens. In the phone app tap **Scan the laptop's code**, check the six
   digits match on both screens, and confirm.
5. Start the agent with Windows, so it keeps running in the background:

   ```powershell
   .\revenant.exe autostart on
   ```

### Optional: lock-screen alerts

Wrong-password alerts need Windows to log failed sign-ins, which takes administrator rights
once. In an administrator terminal:

```powershell
.\revenant.exe alerts-setup
```

Webcam photos are taken only for lock-screen failures and stay on the laptop until you open
them from the phone.

### Optional: settings

Settings live in `%LOCALAPPDATA%\Revenant\config.json`. Restart the agent after editing.

```json
"known_ssids": ["HomeWiFi"],
"portal_command": "pythonw C:\\path\\to\\wifi_login.pyw",
"portal_ssids": ["CampusWiFi"],
"fallback_ssids": ["MyPhoneHotspot"],
"alerts": { "failed_login": true, "usb": true, "unknown_wifi": true }
```

- `known_ssids`: networks that never raise an "unknown Wi-Fi" alert.
- `portal_command`: runs whenever a captive sign-in page is detected on a `portal_ssids` network.
- `fallback_ssids`: saved Wi-Fi profiles tried in order after 45 seconds offline.

### Other commands

```
revenant status            link state, settings, record integrity
revenant audit -n 30       verify the record and print the newest entries
revenant unpair            forget the phone and delete the relay mailbox
revenant autostart off
```

To uninstall: `revenant autostart off`, `revenant unpair`, delete the folder and
`%LOCALAPPDATA%\Revenant`. If you ran `alerts-setup`, remove its task as administrator:
`Unregister-ScheduledTask -TaskPath '\Revenant\' -TaskName FailedSignIn`.

## Privacy and the relay

By default both devices talk through a shared relay on Supabase. It sees mailbox tokens,
message sizes and timing; it never sees keys, commands, files or screens. If you'd rather not
depend on it, run your own in a few minutes: [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).
Pairing tells the phone which relay to use.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before trusting this with anything important.
It is a personal project, not audited software.

## Known limits

- Laptops with Modern Standby (most recent ones) drop Wi-Fi in sleep and ignore wake timers,
  so a sleeping laptop cannot be woken from the phone. Keep it awake on charge and use
  **Lock** plus **Screen off** instead.
- Screen view works on the unlocked desktop only. For signing in at the lock screen, use
  RustDesk; the phone app has a button that opens it.
- The web app at revenant-link.vercel.app works with the shared relay only.

## Building from source

```powershell
# Agent (Python 3.10+)
cd agent
pip install -e ".[photo]"
python -m revenant pair

# Windows executables
powershell -ExecutionPolicy Bypass -File packaging\build.ps1
```

The Android app opens in Android Studio from `android/` (see [android/README.md](android/README.md)).
Releases are built by GitHub Actions; see [docs/RELEASING.md](docs/RELEASING.md).

```
python tests/e2e.py     # agent loop vs the phone-side protocol, through an in-memory relay
```

```
agent/     Python agent for the laptop (+ packaging/ for the .exe builds)
android/   Native Android app (Kotlin, Compose)
app/       Web app (static PWA), deployed to Vercel
relay/     SQL for the Supabase relay
docs/      Protocol, threat model, specs, releasing, self-hosting
tests/     End-to-end protocol tests
```

## License

MIT, see [LICENSE](LICENSE). Bundled fonts are under the SIL Open Font License.
