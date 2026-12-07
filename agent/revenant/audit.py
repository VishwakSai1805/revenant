"""Tamper-evident record of what the agent did.

Each line is {"b": body, "prev": hash of previous line, "h": hash of this line}
where h = SHA-256(prev + "\\n" + b) and b is the JSON text [n, ts_ms, kind, data].

Editing or deleting any line breaks every hash after it. Rewriting the whole
file from scratch is caught by the phone, which remembers the newest (n, h)
it has seen and complains if the laptop later presents a different history.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

GENESIS = "0" * 64


def _hash(prev: str, body: str) -> str:
    return hashlib.sha256((prev + "\n" + body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self.n = 0
        self.head = GENESIS
        self.intact = True
        self._scan()

    def _read(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"b": "", "prev": "", "h": ""})
        return out

    def _scan(self) -> None:
        entries = self._read()
        self.intact = self._verify(entries) == -1
        self.n = len(entries)
        self.head = entries[-1].get("h", GENESIS) if entries else GENESIS

    @staticmethod
    def _verify(entries: list[dict]) -> int:
        """Index of the first broken entry, or -1 if the chain is whole."""
        prev = GENESIS
        for i, e in enumerate(entries):
            body, h = e.get("b"), e.get("h")
            if not isinstance(body, str) or e.get("prev") != prev or _hash(prev, body) != h:
                return i
            try:
                if json.loads(body)[0] != i + 1:
                    return i
            except Exception:
                return i
            prev = h
        return -1

    def add(self, kind: str, data: dict | None = None) -> None:
        with self._lock:
            self.n += 1
            body = json.dumps([self.n, int(time.time() * 1000), kind, data or {}],
                              separators=(",", ":"), ensure_ascii=False)
            h = _hash(self.head, body)
            line = json.dumps({"b": body, "prev": self.head, "h": h}, ensure_ascii=False)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
            self.head = h

    def verify(self) -> tuple[bool, int, int]:
        """(intact, entries, index of first broken entry or -1)."""
        with self._lock:
            entries = self._read()
            bad = self._verify(entries)
            return bad == -1, len(entries), bad

    def tail(self, count: int) -> dict:
        with self._lock:
            entries = self._read()
            bad = self._verify(entries)
            return {
                "entries": entries[-max(1, min(count, 200)):],
                "total": len(entries),
                "intact": bad == -1,
                "broken_at": bad + 1 if bad != -1 else None,
            }

    def head_info(self) -> dict:
        return {"n": self.n, "h": self.head}
