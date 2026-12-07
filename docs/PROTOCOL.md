# Protocol, version 1

Reference implementations: `agent/revenant/protocol.py` and `app/proto.js`.
`tests/e2e.py` checks that the two agree.

## Keys

| Holder | Key | Use |
|---|---|---|
| Laptop | Ed25519 `A_sign`, X25519 `A_dh` | Identity; stored DPAPI-encrypted |
| Phone | Ed25519 `P_sign`, X25519 `P_dh` | Identity; non-extractable WebCrypto keys in IndexedDB |
| Both | 32-byte mailbox token | Names the mailbox on the relay; not a secret that protects content |

## Pairing

1. Laptop shows a QR code holding `https://<app>/#p=<code>`, where
   `code = b64url(0x01 | token[32] | A_sign_pub[32] | A_dh_pub[32] | secret[16])`.
   The fragment is never sent to any server; the app wipes it from the address bar.
2. Phone makes its keys and computes
   `K_pair = HKDF(X25519(P_dh, A_dh), salt = secret, info = "revenant/v1 pair" | A_dh_pub | P_dh_pub)`.
3. Phone posts `0x01 | 0x01 | P_dh_pub | nonce[12] | AES-GCM(K_pair, {sign_pub, name})`,
   with the first 34 bytes as associated data.
4. Laptop derives the same key, opens the envelope, stores the phone's keys and
   destroys the secret. A wrong secret fails authentication and changes nothing.
5. Both show `SAS = SHA-256("revenant/v1 sas" | A_sign | A_dh | P_sign | P_dh)`,
   first 8 bytes, mod 10^6.

## Session keys

```
transcript = SHA-256("revenant/v1 transcript" | A_sign | A_dh | P_sign | P_dh)
K_p2a = HKDF(X25519(A_dh, P_dh), salt = transcript, info = "revenant/v1 p2a")
K_a2p = HKDF(X25519(A_dh, P_dh), salt = transcript, info = "revenant/v1 a2p")
```

## Forward-secret sessions (added in 0.2)

The static keys above never change, so by themselves they give no forward secrecy.
Every time the app opens (and at least every 30 minutes) it starts a session:

1. Phone makes an ephemeral X25519 pair `e` and sends the signed command
   `session.open {epub}` under the static keys.
2. Laptop makes its own ephemeral pair `f`, picks a random 8-byte `sid`, and answers
   `{fpub, sid}` under the static keys.
3. Both derive, then discard `e` and `f`:

```
salt  = SHA-256("revenant/v1 sess" | A_sign | A_dh | P_sign | P_dh | e_pub | f_pub)
ikm   = X25519(e, f) | X25519(A_dh, P_dh)
S_p2a = HKDF(ikm, salt, "revenant/v1 sess p2a" | sid)
S_a2p = HKDF(ikm, salt, "revenant/v1 sess a2p" | sid)
```

Session envelope: `b64url(0x01 | 0x03 | sid[8] | nonce[12] | AES-256-GCM(S, json, aad = first 10 bytes))`.

Session keys exist only in memory on both sides. The laptop keeps at most three and
drops one after two hours idle. If it receives an envelope for a session it no longer
holds (it restarted), it answers `{"ev": "session.gone", "sid"}` under the static keys
and the phone opens a new session and retries once.

Only these operations are accepted under the static keys alone, because they must work
while the laptop is asleep and cannot take part in a handshake: `session.open`, `ping`,
`link.revoke` and the `power.*` commands. Shell, files, telemetry and the record all
require a session, and telemetry is never sent outside one.

## Files (added in 0.2)

Session only. Pieces are 48 KiB, sent one command at a time.

| Operation | Arguments | Answer |
|---|---|---|
| `file.list` | `path` (empty for the shared roots) | `path`, `parent`, `entries[{name, dir, size, mtime, path}]` |
| `file.read` | `path`, `offset` | `data`, `size`, `eof`, and `sha256` of the whole file when `offset` is 0 |
| `file.write` | `name`, `offset`, `data`, `final`, `sha256` | `have`, or `saved` (full path) on the final piece |

Rules enforced on the laptop: every path is fully resolved, then must sit inside one of
`file_roots`; uploads take a bare file name only and land in `file_inbox`; pieces must
arrive in order; the finished upload is hashed and discarded on a mismatch; files over
`file_max_mb` are refused in both directions. The record logs one entry per file and
never the contents.

## Envelope

`b64url(0x01 | 0x02 | nonce[12] | AES-256-GCM(K, json, aad = first 2 bytes))`

## Command (phone to laptop)

```json
{"c": "<command as a JSON string>", "s": "<Ed25519 over 'revenant/v1 cmd' | bytes of c>"}
```

where the command is `{"id", "ctr", "ts", "exp", "op", "args"}`. The signature covers
the exact bytes sent, so nothing has to be canonicalised.

The laptop checks, in order: GCM tag, signature, `ctr` greater than the last accepted,
`now <= exp`, `ts` not more than 120 s ahead, `op` on the allow-list. It saves `ctr`
and writes the record entry before running anything.

## Answer and events (laptop to phone)

`{"re": id, "ok": bool, "data": {...}, "ts"}` or `{"ev": "vitals" | "paired" | "online" | "notice", ...}`.

## Relay

Four SQL functions, callable with the public key, each requiring the mailbox token:
`rv_open`, `rv_post(dir, body)`, `rv_fetch(dir, after)`, `rv_close`. Tables have row
level security on and no policies, so nothing is reachable except through them.
`rv_fetch` deletes everything up to `after` and reports how long ago the other side
last fetched; that number is the pulse on the phone.

## Operations

`ping`, `sys.info`, `power.lock`, `power.sleep`, `power.hibernate`, `power.shutdown`,
`power.restart`, `power.abort`, `power.display_off`, `shell.exec`, `proc.kill`,
`net.status`, `audit.tail`, `link.revoke`, `power.wake`, `desktop.info`, `session.open`,
`file.list`, `file.read`, `file.write`.

## Record

One JSON line per entry: `{"b": body, "prev": hash, "h": hash}` with
`h = SHA-256(prev | "\n" | b)` and `b = [n, ts_ms, kind, data]`. The first `prev` is
64 zeros.
