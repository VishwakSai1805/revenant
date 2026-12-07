# Privacy

Revenant has no accounts, no analytics, no crash reporting and no advertising. The developer
receives no data from your laptop or phone. This page lists everything Revenant stores and
everywhere it goes, so you can check it yourself.

## On your laptop

Everything lives in `%LOCALAPPDATA%\Revenant` unless noted.

| Data | File | Why |
|---|---|---|
| Laptop's private keys and the phone's public keys | `identity.bin`, encrypted with Windows DPAPI | To encrypt and verify messages |
| Settings | `config.json` | Your choices |
| Message counters and relay position | `state.json` | To refuse replayed commands |
| Audit record | `audit.log` | A tamper-evident list of every command run and every message refused |
| Alert webcam photos (if enabled) | `alerts\*.jpg`, newest 50 kept | Evidence of a failed sign-in at the lock screen |
| Files sent from the phone | `Downloads\Revenant` by default | You asked for them to be there |
| Failed sign-in markers (if alerts are set up) | `%ProgramData%\Revenant\signin_failures.log` | Contains only the word `fail` per attempt; no usernames or passwords |

Nothing above leaves the laptop except in answer to a command from your paired phone, inside
an encrypted envelope.

## What the phone can see

Only what you ask for, while you ask for it: vitals (battery, CPU, memory, disk, Wi-Fi name,
uptime, top process names), folder listings and files inside the allowed folders, the clipboard,
the screen while you're viewing it, shell command output, alert photos and the audit record.
Each of these is recorded in the audit record, which you can read on the phone (**Record**) or
the laptop (`revenant audit`).

## On your phone

| Data | Where | Why |
|---|---|---|
| Phone's private keys | App storage, wrapped by an Android Keystore key | To sign commands |
| The laptop's public keys, relay address, last-seen time | App storage | To reach the right laptop |
| Recent alerts and photos you opened | App storage | To show alert history |

Uninstalling the app deletes all of it.

Android permissions: **Internet** (reach the relay), **Biometric** (unlock the app),
**Notifications** (alerts) and **Vibrate**. No location, contacts, camera, microphone or storage
permissions.

## On the relay

Messages travel through a relay database on Supabase. By default this is a shared instance
run by the Revenant developer; you can run your own ([docs/SELF_HOSTING.md](docs/SELF_HOSTING.md)).

The relay stores:

- a SHA-256 hash of each mailbox's random token (not the token itself),
- encrypted envelopes, which it cannot decrypt, deleted once the other device has fetched them
  and after 24 hours at most,
- when each side was last seen, and when each envelope was created.

Whoever operates the relay, and Supabase as its host, can see that a mailbox exists, how often
it is used, envelope sizes, and the IP addresses that connect, as any web service can. They
cannot see keys, commands, files, screens, photos or anything else inside an envelope.
`revenant unpair` deletes the mailbox and everything in it.

## Third parties

- **Supabase** hosts the shared relay ([privacy policy](https://supabase.com/privacy)).
- **Vercel** hosts the optional web app ([privacy policy](https://vercel.com/legal/privacy-policy)).
- **GitHub** hosts the downloads.

## Questions

Open an issue on GitHub. For anything sensitive, see [SECURITY.md](SECURITY.md).
