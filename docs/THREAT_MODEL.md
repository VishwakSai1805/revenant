# Threat model

Revenant is a remote administration tool for one machine and one owner. If its
pairing or command path is weak it is a backdoor, so this document comes before
features.

## Assets

1. Control of the laptop (power state, a shell as the logged-in user).
2. The laptop's and phone's private keys.
3. The integrity of the record of what was done.

## Who is assumed hostile

| Adversary | Can do | Cannot do |
|---|---|---|
| The relay operator, or anyone who breaches it | Read, drop, delay, reorder and replay envelopes; see when each side checks in | Read contents, forge a command, replay a command successfully |
| The network (hostel Wi-Fi, captive portal, hotspot) | Block or observe TLS traffic to the relay | Anything the relay cannot |
| Someone who photographs the QR code | Race the owner to pair, within ten minutes | Pair unnoticed: the secret is single use, and the owner's phone then fails to pair |
| Someone who later obtains the mailbox token | Post junk and fetch ciphertext | Decrypt, forge, or pass authentication |
| Malware running as another Windows user | Reach the relay | Open `identity.bin` (DPAPI, per-user) |

## Defences, and what each one stops

| Defence | Stops |
|---|---|
| X25519 + HKDF-SHA256 + AES-256-GCM on every envelope, keys never leave the two devices | Relay or network reading or altering anything |
| Laptop public keys travel in the QR code, on screen, never over the network | Man-in-the-middle at pairing |
| One-time 128-bit pairing secret salted into the pairing key | Anyone who did not see the laptop screen pairing a phone |
| Six-digit code derived from all four public keys, shown on both screens | Silent key substitution |
| Ed25519 signature on every command, checked after decryption | A stolen session key alone being enough to issue commands |
| Strictly increasing counter, saved to disk before the command runs | Replay, including across agent restarts |
| Expiry on every command (60 s live, 12 h when queued) | A delayed envelope acting long after it was sent |
| Separate key per direction | Reflecting the laptop's own messages back at it |
| Allow-list of operations | Anything not explicitly implemented |
| Hash-chained record, head remembered by the phone | Quietly editing, deleting or rewriting history |
| Phone keys generated non-extractable in WebCrypto | Script on the page reading the private keys |
| Outbound HTTPS only, no listening port | Scanning or direct attack on the laptop from the network |
| Per-session ephemeral X25519 mixed into the keys, never stored | Reading recorded shell, file and telemetry traffic after a key theft |
| File access fenced to listed folders after resolving the path; uploads to one inbox under a bare name; SHA-256 on every transfer | Path traversal, overwriting files, silent corruption |
| Press-and-hold to send, shell never queued | Accidental taps; a shell command running hours later |
| Strict Content-Security-Policy, no third-party script | Injected script in the phone app |

## Known gaps (be honest about these in interviews)

1. **Forward secrecy covers sessions, not queued commands.** Shell, files, telemetry
   and the record travel under per-session ephemeral keys that are never stored, so
   recorded traffic stays unreadable after a later key theft. Power commands queued
   while the laptop is asleep still use the static keys, because a sleeping laptop
   cannot do a handshake. Their contents are low value ("lock", "shut down"), and they
   remain signed, counted and expiring. There is no ratchet inside a session; keys
   change per session and at least every 30 minutes.
2. **The phone app's host is trusted.** Whoever controls the Vercel deployment could
   ship script that signs commands with the non-extractable key while the app is open.
   Fix: a native Android app with hardware-backed keys, or pin the deployed files.
3. **An unlocked phone is full control.** There is no biometric gate yet. Fix: WebAuthn
   or Android BiometricPrompt before each dangerous command.
4. **Admin or same-user malware on the laptop wins.** It can read the keys through
   DPAPI and rewrite the record. The phone's remembered record head detects the
   rewrite, nothing prevents it.
5. **The relay sees metadata**: check-in times and message sizes.
6. **The relay can be flooded.** Mailbox creation is open; limits are a per-mailbox cap
   and a global cap, not real rate limiting.
7. **Single random AES-GCM nonce per message.** Fine below roughly 2^32 messages per
   key; re-pair long before that.
8. **The text typeface loads from Google Fonts**, one third-party request with no
   script. `app/fonts/schibsted-grotesk.woff2` is included to self-host it.
9. **The shell is the logged-in user.** It is as powerful as sitting at the keyboard.
   Set `"shell_enabled": false` in config.json to remove it.

## Security review, version 0.2.1

A pass over the whole codebase after sessions and file transfer were added.

| Finding | Severity | Status |
|---|---|---|
| If a session was dropped while a shell or file answer was being prepared, the answer was sealed under the long-term keys instead, silently losing forward secrecy for that message | High | Fixed: session answers are now discarded and the phone is told to open a new session |
| The laptop accepted any expiry the phone chose, so a relay could hold a signed power command indefinitely and deliver it later | Medium | Fixed: lifetimes over 13 hours are refused. A relay can still delay a queued command by up to 12 hours; that is inherent to queueing |
| The Wi-Fi login script ran on any network showing a sign-in page, so a rogue hotspot with a fake portal could collect the hostel login | Medium | Mitigated: set `portal_ssids` in config.json to the networks it may run on. Network names can be spoofed, so the script itself should only post to the real portal over HTTPS |
| The folder fence compared paths case-sensitively on a case-insensitive file system | Low | Fixed |
| Uploads could be named after Windows devices (NUL, CON, COM1) | Low | Fixed |
| The pairing page, which holds the one-time secret, stayed on disk if pairing was cancelled | Low | Fixed: removed on exit. The secret also expires after ten minutes |

Reviewed and left as they are, by design:

- The shell is as powerful as the logged-in user and its commands appear in the record.
  Do not type passwords into it.
- A shell command that outlives its time limit is stopped, but programs it started may
  keep running.
- Keys on the laptop are protected by Windows DPAPI for your user account, so any
  program already running as you can read them (gap 4).
- Anyone holding the unlocked, paired phone has full control (gap 3).
- With RustDesk installed, its permanent password is a second way into the laptop that
  Revenant does not protect.

## Alerts (0.4.0)

| Decision | Why |
|---|---|
| Alerts travel under the long-term keys | The phone's app may be closed with no session open; an alert must still arrive |
| Webcam photos stay on the laptop and travel only inside a session | A photo of a person is the most sensitive thing Revenant produces; it gets forward secrecy |
| Failed sign-ins are reported by a SYSTEM scheduled task appending to `%ProgramData%\Revenant\signin_failures.log` | Only administrators can read the Security log; the agent stays an ordinary user process |

Known gaps: any local user can append to that file and raise a false alert, or delete it.
The phone checks for alerts every 15 minutes while the app is closed (Android's minimum),
so an alert can take that long to show. Windows Hello PIN failures may not produce event
4625 on every build; test with a wrong PIN.

### Finding, 0.4.2: false wrong-password alerts

In real use the laptop raised 106 wrong-password alerts in two weeks, 92 of them in one
day. The Security log showed every one as a failed logon of type 2 for the owner's own
account, made by chrome.exe while the laptop was unlocked and in use: Chrome testing
for a blank Windows password. Filtering by logon type could not separate this from a real
attempt. The rule now is the one that matches the threat: a failure counts only if the
lock screen was showing within the previous 60 seconds.


## 0.5.0: public release

- **Shared relay abuse.** The default relay accepts `rv_open` from anyone with the public key.
  An attacker can exhaust the mailbox cap (denial of service for new pairings) but cannot read,
  forge or replay anything, as before. Mitigation: self-hosting (docs/SELF_HOSTING.md).
- **Relay in the pairing code.** A self-hosted relay URL and key travel inside the QR code,
  which is already the trust anchor (it carries the agent's public keys and one-time secret).
  Someone who can swap the QR can already pair a phone of their own; the six-digit check still
  catches a swapped code. The phone accepts only `https://` relays.
- **Unsigned binaries.** The Windows executables are not code-signed, so users must trust the
  GitHub release and the published SHA-256 sums. The APK is signed with a key held as a
  GitHub secret; losing it means users must uninstall before updating.
