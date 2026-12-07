"""On-disk state for the agent.

  identity.bin   private keys, mailbox token, paired phone. Encrypted with
                 Windows DPAPI, so it only opens for this Windows user.
  state.json     replay counter and relay cursor. Not secret.
  config.json    settings you can edit by hand.
  audit.log      hash-chained record of everything the agent did.
"""
from __future__ import annotations

import json
import os
import sys
import threading

IS_WIN = os.name == "nt"

# The shared relay everyone can use. It stores only sealed envelopes and cannot
# read or forge anything; point relay_url and relay_key at your own Supabase
# project to self-host (docs/SELF_HOSTING.md). Pairing tells the phone.
DEFAULT_CONFIG = {
    "relay_url": "https://lizohvyhwrrasagxsgom.supabase.co",
    "relay_key": "sb_publishable_3sspLOuFb1XKz5IyYlEmLA_e36sMLzS",
    "app_url": "https://revenant-link.vercel.app",
    # Remote shell. Turn off to make the agent power-and-telemetry only.
    "shell_enabled": True,
    "shell_timeout": 30,
    # Network watchdog. portal_command is run whenever a sign-in page is
    # detected, for example: "python C:\\Scripts\\wifi_login.py"
    "watchdog": True,
    "portal_command": "",
    # Wi-Fi names on which portal_command may run. Empty means any network,
    # which would also hand your login to a fake sign-in page on a rogue one.
    "portal_ssids": [],
    # Saved Wi-Fi profiles to try, in order, when the network has been
    # unreachable for a while. Put your phone hotspot's name here.
    "fallback_ssids": [],
    # The laptop wakes itself this often to check the relay for a wake request
    # or queued commands. 0 switches it off. wake_hold_minutes is how long a
    # wake request keeps it up.
    "wake_checkin_minutes": 15,
    "wake_hold_minutes": 30,
    # Folders the phone may browse and fetch from. Empty means Desktop,
    # Documents and Downloads. Files sent from the phone land in file_inbox
    # (empty means Downloads\\Revenant).
    "file_roots": [],
    "file_inbox": "",
    "file_max_mb": 25,
    # Screen view from the phone (unlocked desktop only).
    "screen_enabled": True,
    # Security alerts sent to the phone. Each kind can be switched off here.
    # Failed sign-ins also need `python -m revenant alerts-setup` once, as admin.
    "alerts_enabled": True,
    "alerts": {"failed_login": True, "usb": True, "wifi": True, "photo": True},
    # Your own Wi-Fi networks, besides portal_ssids and fallback_ssids. Joining
    # any other network raises an alert, and locks the laptop if asked to.
    "known_ssids": [],
    "lock_on_unknown_wifi": False,
    # The icon near the clock (Show recent activity, Pause, Quit).
    "tray": True,
}


def default_home() -> str:
    override = os.environ.get("REVENANT_HOME")
    if override:
        return override
    if IS_WIN:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "Revenant")
    return os.path.join(os.path.expanduser("~"), ".revenant")


# ---------------------------------------------------------------- DPAPI

def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


_MAGIC_DPAPI = b"RVD1"
_MAGIC_PLAIN = b"RVP1"


def protect(data: bytes) -> bytes:
    if IS_WIN:
        return _MAGIC_DPAPI + _dpapi(data, True)
    return _MAGIC_PLAIN + data


def unprotect(blob: bytes) -> bytes:
    if blob[:4] == _MAGIC_DPAPI:
        if not IS_WIN:
            raise RuntimeError("identity was sealed on Windows and cannot be opened here")
        return _dpapi(blob[4:], False)
    if blob[:4] == _MAGIC_PLAIN:
        return blob[4:]
    raise RuntimeError("identity file is corrupt")


# ---------------------------------------------------------------- store

def _write_atomic(path: str, data: bytes) -> None:
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class Store:
    def __init__(self, home: str | None = None):
        self.home = home or default_home()
        os.makedirs(self.home, exist_ok=True)
        if not IS_WIN:
            try:
                os.chmod(self.home, 0o700)
            except OSError:
                pass
        self._lock = threading.Lock()
        self._lock_fh = None

    def path(self, name: str) -> str:
        return os.path.join(self.home, name)

    # -- config
    def config(self) -> dict:
        cfg = dict(DEFAULT_CONFIG)
        path = self.path("config.json")
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                cfg.update(json.load(fh))
        else:
            self.save_config(cfg)
        return cfg

    def save_config(self, cfg: dict) -> None:
        _write_atomic(self.path("config.json"),
                      json.dumps(cfg, indent=2).encode("utf-8"))

    # -- identity (secret)
    def load_identity(self) -> dict | None:
        path = self.path("identity.bin")
        if not os.path.exists(path):
            return None
        with open(path, "rb") as fh:
            return json.loads(unprotect(fh.read()).decode("utf-8"))

    def save_identity(self, ident: dict) -> None:
        with self._lock:
            _write_atomic(self.path("identity.bin"),
                          protect(json.dumps(ident).encode("utf-8")))
            if not IS_WIN:
                os.chmod(self.path("identity.bin"), 0o600)

    # -- state (not secret)
    def load_state(self) -> dict:
        state = {"last_ctr": 0, "after": 0}
        path = self.path("state.json")
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    state.update(json.load(fh))
            except (OSError, ValueError):
                pass
        return state

    def save_state(self, state: dict) -> None:
        with self._lock:
            _write_atomic(self.path("state.json"), json.dumps(state).encode("utf-8"))

    # -- single instance
    def acquire_lock(self) -> bool:
        """Only one agent may read the mailbox at a time."""
        fh = open(self.path("agent.lock"), "a+")
        try:
            if IS_WIN:
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        self._lock_fh = fh
        return True

    def release_lock(self) -> None:
        """Let another agent (the background one) take over the mailbox."""
        if self._lock_fh:
            try:
                if IS_WIN:
                    import msvcrt
                    self._lock_fh.seek(0)
                    msvcrt.locking(self._lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            self._lock_fh.close()
            self._lock_fh = None


def eprint(*args) -> None:
    print(*args, file=sys.stderr, flush=True)
