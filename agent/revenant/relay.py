"""Client for the relay: four HTTPS calls, all outbound on port 443.

The relay is not trusted. It stores and forwards ciphertext and learns only
when each side last checked in. Nothing here needs an open inbound port, so
it works from behind hostel NAT, client isolation and phone hotspots alike.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request


class RelayError(Exception):
    pass


class Relay:
    def __init__(self, url: str, key: str, token: str):
        self.url = url.rstrip("/")
        self.key = key
        self.token = token

    def _rpc(self, fn: str, payload: dict, timeout: float = 15.0):
        req = urllib.request.Request(
            f"{self.url}/rest/v1/rpc/{fn}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"apikey": self.key, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:300].decode("utf-8", "replace")
            raise RelayError(f"relay answered {exc.code}: {detail}") from exc
        except Exception as exc:  # URLError, timeout, TLS failure, captive portal
            raise RelayError(f"relay unreachable: {exc}") from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            # A captive portal answering with its sign-in page lands here.
            raise RelayError("relay answer was not JSON") from exc

    def open(self) -> None:
        self._rpc("rv_open", {"p_token": self.token})

    def post(self, direction: int, body: str) -> int:
        return self._rpc("rv_post", {"p_token": self.token, "p_dir": direction, "p_body": body})

    def fetch(self, direction: int, after: int) -> dict:
        res = self._rpc("rv_fetch", {"p_token": self.token, "p_dir": direction, "p_after": after})
        if not isinstance(res, dict) or "env" not in res:
            raise RelayError("unexpected relay answer")
        return res

    def close(self) -> None:
        self._rpc("rv_close", {"p_token": self.token})


class MemoryRelay:
    """In-process stand-in with the same behaviour as the SQL functions.
    Used by the tests; never used in production."""

    def __init__(self):
        self._lock = threading.Lock()
        self._next = 1
        self._env: list[tuple[int, int, str]] = []
        self._seen = {0: None, 1: None}
        self._clock = 0

    def open(self) -> None:
        pass

    def post(self, direction: int, body: str) -> int:
        with self._lock:
            eid = self._next
            self._next += 1
            self._env.append((eid, direction, body))
            return eid

    def fetch(self, direction: int, after: int) -> dict:
        import time
        with self._lock:
            now = time.time()
            self._seen[direction] = now
            self._env = [e for e in self._env if not (e[1] == direction and e[0] <= after)]
            mine = [e for e in self._env if e[1] == direction and e[0] > after][:50]
            peer = self._seen[1 - direction]
            return {
                "env": [{"id": e[0], "body": e[2], "age_ms": 0} for e in mine],
                "peer_age_ms": None if peer is None else int((now - peer) * 1000),
                "pending": sum(1 for e in self._env if e[1] == 1 - direction),
            }

    def close(self) -> None:
        with self._lock:
            self._env.clear()
