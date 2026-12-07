"""Revenant wire protocol, version 1.

Everything that crosses the relay is produced or consumed here. The relay only
ever sees the output of seal() / seal_pair(): opaque base64url text.

Primitives (all standard, nothing invented):
  X25519            key agreement between the laptop and the phone
  HKDF-SHA256       key derivation, bound to both parties' public keys
  AES-256-GCM       authenticated encryption of every envelope
  Ed25519           signature on every command, checked before anything runs

The phone side of this file exists so the protocol can be tested end to end in
Python and serves as the reference for app/proto.js, which must stay in step.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
T_PAIR = 1
T_MSG = 2
CTX = b"revenant/v1"

TOKEN_LEN = 32
PUB_LEN = 32
SECRET_LEN = 16
NONCE_LEN = 12


class ProtocolError(Exception):
    """Raised for anything malformed, forged, replayed or expired."""


# ---------------------------------------------------------------- encoding

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_dec(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # binascii.Error, ValueError
        raise ProtocolError("bad base64") from exc


def now_ms() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------- keys

def new_sign_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def new_dh_key() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def raw_private(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def raw_public(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def load_sign_key(raw: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_dh_key(raw: bytes) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(raw)


def dh(private: X25519PrivateKey, peer_public_raw: bytes) -> bytes:
    try:
        return private.exchange(X25519PublicKey.from_public_bytes(peer_public_raw))
    except Exception as exc:
        raise ProtocolError("bad peer key") from exc


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def fingerprint(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


# ---------------------------------------------------------------- pairing

def make_pair_code(token: bytes, a_sign_pub: bytes, a_dh_pub: bytes, secret: bytes) -> str:
    """The contents of the QR code. Shown on the laptop screen, never sent."""
    assert len(token) == TOKEN_LEN and len(secret) == SECRET_LEN
    return b64u(bytes([VERSION]) + token + a_sign_pub + a_dh_pub + secret)


def parse_pair_code(code: str) -> dict:
    raw = b64u_dec(code.strip())
    if len(raw) != 1 + TOKEN_LEN + 2 * PUB_LEN + SECRET_LEN or raw[0] != VERSION:
        raise ProtocolError("not a Revenant pairing code")
    p = 1
    token = raw[p:p + TOKEN_LEN]; p += TOKEN_LEN
    a_sign = raw[p:p + PUB_LEN]; p += PUB_LEN
    a_dh = raw[p:p + PUB_LEN]; p += PUB_LEN
    secret = raw[p:]
    return {"token": token, "a_sign_pub": a_sign, "a_dh_pub": a_dh, "secret": secret}


def mailbox_token(token: bytes) -> str:
    """The relay-facing name of the mailbox. Knowing it lets you post and
    fetch ciphertext, nothing more."""
    return b64u(token)


def pair_key(shared: bytes, secret: bytes, a_dh_pub: bytes, p_dh_pub: bytes) -> bytes:
    """Key for the single pairing envelope. Salted with the one-time secret
    from the QR code, so only a device that saw the laptop screen can make it."""
    return _hkdf(shared, secret, CTX + b" pair" + a_dh_pub + p_dh_pub)


def session_keys(shared: bytes, a_sign_pub: bytes, a_dh_pub: bytes,
                 p_sign_pub: bytes, p_dh_pub: bytes) -> tuple[bytes, bytes]:
    """Returns (phone->agent key, agent->phone key). Separate keys per
    direction mean an envelope can never be reflected back at its sender."""
    transcript = hashlib.sha256(
        CTX + b" transcript" + a_sign_pub + a_dh_pub + p_sign_pub + p_dh_pub
    ).digest()
    return (_hkdf(shared, transcript, CTX + b" p2a"),
            _hkdf(shared, transcript, CTX + b" a2p"))


def sas(a_sign_pub: bytes, a_dh_pub: bytes, p_sign_pub: bytes, p_dh_pub: bytes) -> str:
    """Six digits both screens show after pairing. Different digits mean the
    two devices do not agree on who they paired with."""
    digest = hashlib.sha256(
        CTX + b" sas" + a_sign_pub + a_dh_pub + p_sign_pub + p_dh_pub
    ).digest()
    return "%06d" % (int.from_bytes(digest[:8], "big") % 1_000_000)


# ---------------------------------------------------------------- envelopes

def envelope_type(body: str) -> int:
    raw = b64u_dec(body)
    if len(raw) < 2 or raw[0] != VERSION:
        raise ProtocolError("unknown envelope version")
    return raw[1]


def seal(key: bytes, obj: dict) -> str:
    header = bytes([VERSION, T_MSG])
    nonce = os.urandom(NONCE_LEN)
    plain = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return b64u(header + nonce + AESGCM(key).encrypt(nonce, plain, header))


def open_sealed(key: bytes, body: str) -> dict:
    raw = b64u_dec(body)
    if len(raw) < 2 + NONCE_LEN + 16 or raw[0] != VERSION or raw[1] != T_MSG:
        raise ProtocolError("not a sealed envelope")
    header, nonce, ct = raw[:2], raw[2:2 + NONCE_LEN], raw[2 + NONCE_LEN:]
    try:
        plain = AESGCM(key).decrypt(nonce, ct, header)
    except InvalidTag as exc:
        raise ProtocolError("envelope failed authentication") from exc
    try:
        obj = json.loads(plain.decode("utf-8"))
    except Exception as exc:
        raise ProtocolError("envelope is not JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("envelope is not an object")
    return obj


def seal_pair(key: bytes, p_dh_pub: bytes, obj: dict) -> str:
    header = bytes([VERSION, T_PAIR]) + p_dh_pub
    nonce = os.urandom(NONCE_LEN)
    plain = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return b64u(header + nonce + AESGCM(key).encrypt(nonce, plain, header))


def pair_envelope_dh_pub(body: str) -> bytes:
    raw = b64u_dec(body)
    if len(raw) < 2 + PUB_LEN + NONCE_LEN + 16 or raw[0] != VERSION or raw[1] != T_PAIR:
        raise ProtocolError("not a pairing envelope")
    return raw[2:2 + PUB_LEN]


def open_pair(key: bytes, body: str) -> dict:
    raw = b64u_dec(body)
    header = raw[:2 + PUB_LEN]
    nonce = raw[2 + PUB_LEN:2 + PUB_LEN + NONCE_LEN]
    ct = raw[2 + PUB_LEN + NONCE_LEN:]
    try:
        plain = AESGCM(key).decrypt(nonce, ct, header)
        obj = json.loads(plain.decode("utf-8"))
    except Exception as exc:
        raise ProtocolError("pairing envelope failed authentication") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("pairing envelope is not an object")
    return obj


# ---------------------------------------------------------------- commands

_SIG_CTX = CTX + b" cmd"


def sign_command(sign_key: Ed25519PrivateKey, cmd: dict) -> dict:
    """Phone side. The signature covers the exact bytes of the serialised
    command, so there is no canonicalisation step to get wrong."""
    text = json.dumps(cmd, separators=(",", ":"), ensure_ascii=False)
    sig = sign_key.sign(_SIG_CTX + text.encode("utf-8"))
    return {"c": text, "s": b64u(sig)}


def verify_command(p_sign_pub: bytes, inner: dict) -> dict:
    """Agent side. Returns the command only if the phone's key signed it."""
    text, sig = inner.get("c"), inner.get("s")
    if not isinstance(text, str) or not isinstance(sig, str):
        raise ProtocolError("not a command")
    try:
        Ed25519PublicKey.from_public_bytes(p_sign_pub).verify(
            b64u_dec(sig), _SIG_CTX + text.encode("utf-8")
        )
    except InvalidSignature as exc:
        raise ProtocolError("bad command signature") from exc
    try:
        cmd = json.loads(text)
    except Exception as exc:
        raise ProtocolError("command is not JSON") from exc
    if not isinstance(cmd, dict):
        raise ProtocolError("command is not an object")
    for field, kind in (("id", str), ("op", str), ("ctr", int), ("ts", int), ("exp", int)):
        if not isinstance(cmd.get(field), kind) or isinstance(cmd.get(field), bool):
            raise ProtocolError("command missing " + field)
    if not isinstance(cmd.get("args", {}), dict):
        raise ProtocolError("command args must be an object")
    return cmd


CLOCK_SKEW_MS = 120_000
MAX_TTL_MS = 13 * 3600 * 1000   # the app queues for 12 hours at most


def check_fresh(cmd: dict, last_ctr: int, now: int | None = None) -> None:
    """Replay and expiry checks. The counter must strictly increase, the
    command must not be past its expiry, and it must not claim to be from
    the future beyond ordinary clock skew."""
    now = now_ms() if now is None else now
    if cmd["ctr"] <= last_ctr:
        raise ProtocolError("replayed command")
    if now > cmd["exp"]:
        raise ProtocolError("expired command")
    if cmd["ts"] > now + CLOCK_SKEW_MS:
        raise ProtocolError("command dated in the future")
    if cmd["exp"] - cmd["ts"] > MAX_TTL_MS:
        # Bounds how long a relay could sit on a command before delivering it.
        raise ProtocolError("command lifetime too long")


# ---------------------------------------------------------------- sessions (forward secrecy)
#
# The static keys above authenticate the two devices but never change, so on
# their own they give no forward secrecy. A session adds a fresh X25519 pair on
# each side. Both ephemeral private keys live in memory only and are dropped
# once the session keys exist, so recorded traffic stays unreadable even if a
# device's long-term keys are stolen later.

T_SESS = 3
SID_LEN = 8


def session_ephemeral_keys(ss_eph: bytes, shared_static: bytes, a_sign_pub: bytes,
                           a_dh_pub: bytes, p_sign_pub: bytes, p_dh_pub: bytes,
                           e_pub: bytes, f_pub: bytes, sid: bytes) -> tuple[bytes, bytes]:
    """(phone->agent key, agent->phone key) for one session. The static shared
    secret is mixed in so only the paired devices can complete the exchange;
    the ephemeral one is what makes the result unrecoverable afterwards."""
    salt = hashlib.sha256(CTX + b" sess" + a_sign_pub + a_dh_pub + p_sign_pub
                          + p_dh_pub + e_pub + f_pub).digest()
    ikm = ss_eph + shared_static
    return (_hkdf(ikm, salt, CTX + b" sess p2a" + sid),
            _hkdf(ikm, salt, CTX + b" sess a2p" + sid))


def seal_session(key: bytes, sid: bytes, obj: dict) -> str:
    header = bytes([VERSION, T_SESS]) + sid
    nonce = os.urandom(NONCE_LEN)
    plain = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return b64u(header + nonce + AESGCM(key).encrypt(nonce, plain, header))


def session_id_of(body: str) -> bytes:
    raw = b64u_dec(body)
    if len(raw) < 2 + SID_LEN + NONCE_LEN + 16 or raw[0] != VERSION or raw[1] != T_SESS:
        raise ProtocolError("not a session envelope")
    return raw[2:2 + SID_LEN]


def open_session(key: bytes, body: str) -> dict:
    raw = b64u_dec(body)
    cut = 2 + SID_LEN
    header, nonce, ct = raw[:cut], raw[cut:cut + NONCE_LEN], raw[cut + NONCE_LEN:]
    try:
        obj = json.loads(AESGCM(key).decrypt(nonce, ct, header).decode("utf-8"))
    except Exception as exc:
        raise ProtocolError("session envelope failed authentication") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("envelope is not an object")
    return obj
