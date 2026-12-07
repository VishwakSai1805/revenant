"""Network watchdog.

Hostel Wi-Fi drops, forgets logins and switches off at night. A login script
that only runs at startup cannot recover from any of that. This thread keeps
probing and reacts to what it finds:

  online    nothing to do
  captive   a sign-in page is intercepting traffic: run portal_command
  offline   no route at all: after a while, try the fallback Wi-Fi profiles
            (for example your phone's hotspot)
"""
from __future__ import annotations

import subprocess
import threading
import time
import urllib.error
import urllib.request

from .ops import IS_WIN, NO_WINDOW

PROBE_URL = "http://connectivitycheck.gstatic.com/generate_204"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def probe(timeout: float = 5.0) -> str:
    """A real internet connection answers the probe with an empty 204.
    A captive portal answers with a page or a redirect to its sign-in form."""
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(PROBE_URL, timeout=timeout) as resp:
            return "online" if resp.status == 204 else "captive"
    except urllib.error.HTTPError:
        return "captive"
    except Exception:
        return "offline"


class NetWatch(threading.Thread):
    def __init__(self, cfg: dict, audit, on_change=None):
        super().__init__(daemon=True, name="netwatch")
        self.cfg = cfg
        self.audit = audit
        self.on_change = on_change
        self.state = "unknown"
        self.since = time.time()
        self.logins = 0
        self.last_login = 0.0
        self.last_fallback = 0.0
        self._fallback_i = 0
        self._stop = threading.Event()
        self._kick = threading.Event()

    def stop(self) -> None:
        self._stop.set()
        self._kick.set()

    def kick(self) -> None:
        """Probe now instead of waiting. Called when the relay stops answering."""
        self._kick.set()

    def status(self) -> dict:
        return {"state": self.state, "for_s": int(time.time() - self.since),
                "logins": self.logins,
                "portal_configured": bool(self.cfg.get("portal_command"))}

    def _set(self, state: str) -> None:
        if state != self.state:
            previous, self.state, self.since = self.state, state, time.time()
            if previous != "unknown":
                self.audit.add("net", {"from": previous, "to": state})
            if self.on_change:
                self.on_change(previous, state)

    def _portal_login(self) -> None:
        command = self.cfg.get("portal_command")
        if not command or time.time() - self.last_login < 30:
            return
        self.last_login = time.time()
        allowed = self.cfg.get("portal_ssids") or []
        if allowed:
            # A sign-in page on an unknown network may be someone harvesting
            # logins. Only hand over credentials on networks named in config.
            from .ops import wifi_ssid
            ssid = wifi_ssid()
            if ssid not in allowed:
                self.audit.add("net.portal_skipped", {"ssid": ssid})
                return
        try:
            p = subprocess.run(command, shell=True, capture_output=True, timeout=90,
                               creationflags=NO_WINDOW)
            self.logins += 1
            self.audit.add("net.portal_login", {"exit": p.returncode})
        except subprocess.TimeoutExpired:
            self.audit.add("net.portal_login", {"exit": "timeout"})
        except OSError as exc:
            self.audit.add("net.portal_login", {"error": str(exc)})

    def _try_fallback(self) -> None:
        ssids = self.cfg.get("fallback_ssids") or []
        if not IS_WIN or not ssids or time.time() - self.last_fallback < 60:
            return
        self.last_fallback = time.time()
        ssid = ssids[self._fallback_i % len(ssids)]
        self._fallback_i += 1
        try:
            p = subprocess.run(["netsh", "wlan", "connect", "name=" + ssid],
                               capture_output=True, timeout=20, creationflags=NO_WINDOW)
            self.audit.add("net.fallback", {"ssid": ssid, "exit": p.returncode})
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.audit.add("net.fallback", {"ssid": ssid, "error": str(exc)})

    def run(self) -> None:
        wait = 10.0
        while not self._stop.is_set():
            state = probe()
            self._set(state)
            if state == "online":
                wait = 30.0
            elif state == "captive":
                self._portal_login()
                wait = 8.0
            else:
                if time.time() - self.since > 45:
                    self._try_fallback()
                wait = 10.0 if time.time() - self.since < 120 else 45.0
            self._kick.wait(wait)
            self._kick.clear()
