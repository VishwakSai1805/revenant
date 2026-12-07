"""Security alerts: things worth telling the owner about while they are away.

  failed_login  someone typed a wrong Windows password (needs `alerts-setup`)
  usb           a USB drive was plugged in
  wifi          the laptop joined a network that is not one of yours
  test          sent from the phone to check the whole chain

An alert travels to the phone under the long-term keys, because the phone
may have no session open (the app can be closed). The webcam photo does
not travel with it: it stays on the laptop and is fetched inside a
forward-secret session only when the owner asks for it.
"""
from __future__ import annotations

import base64
import io
import os
import threading
import time
import uuid

import psutil

from . import ops

SIGNIN_LOG = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Revenant", "signin_failures.log")
PHOTO_BUDGET = 55_000
KEEP_PHOTOS = 50


def take_photo(path: str) -> bool:
    """One webcam frame as a small JPEG. Needs opencv (pip install -e .[photo])
    and Windows' "Let desktop apps access your camera" switched on."""
    try:
        import cv2
    except ImportError:
        return False
    cam = cv2.VideoCapture(0, cv2.CAP_DSHOW) if ops.IS_WIN else cv2.VideoCapture(0)
    try:
        if not cam.isOpened():
            return False
        frame = None
        for _ in range(12):            # let auto-exposure settle
            ok, f = cam.read()
            if ok:
                frame = f
            time.sleep(0.05)
        if frame is None:
            return False
    finally:
        cam.release()
    h, w = frame.shape[:2]
    if w > 640:
        frame = cv2.resize(frame, (640, h * 640 // w))
    for q in (75, 60, 45, 30):
        ok, buf = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, q])
        if ok and len(buf) <= PHOTO_BUDGET:
            with open(path, "wb") as fh:
                fh.write(buf.tobytes())
            return True
    return False


class Alerts(threading.Thread):
    def __init__(self, agent):
        super().__init__(daemon=True, name="alerts")
        self.agent = agent
        self.cfg = agent.cfg.get("alerts") or {}
        self.dir = agent.store.path("alerts")
        os.makedirs(self.dir, exist_ok=True)
        self._stop = threading.Event()
        self._signin_size = self._size(SIGNIN_LOG)
        self._drives = self._removable()
        self._last_ssid = None
        self._last_wifi_check = 0.0
        self._last_photo = 0.0
        self._signin_held = 0          # failures not yet reported
        self._signin_last = 0.0
        self._locked_at = 0.0          # last time the lock screen was seen

    def on(self, kind: str) -> bool:
        return self.cfg.get(kind, True)

    def stop(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------ raising

    def raise_alert(self, kind: str, text: str, photo: bool = False) -> str:
        aid = uuid.uuid4().hex[:12]
        has_photo = False
        if photo and self.on("photo") and time.time() - self._last_photo > 20:
            self._last_photo = time.time()
            has_photo = take_photo(os.path.join(self.dir, aid + ".jpg"))
            self._prune()
        self.agent.audit.add("alert", {"id": aid, "kind": kind, "text": text, "photo": has_photo})
        self.agent._event({"ev": "alert", "id": aid, "kind": kind, "text": text, "photo": has_photo})
        return aid

    def photo(self, aid: str) -> dict:
        if not (isinstance(aid, str) and len(aid) == 12 and all(c in "0123456789abcdef" for c in aid)):
            raise ValueError("bad alert id")
        path = os.path.join(self.dir, aid + ".jpg")
        if not os.path.exists(path):
            raise ValueError("no photo for that alert")
        with open(path, "rb") as fh:
            return {"img": base64.urlsafe_b64encode(fh.read()).rstrip(b"=").decode("ascii")}

    def _prune(self) -> None:
        photos = sorted((os.path.join(self.dir, f) for f in os.listdir(self.dir) if f.endswith(".jpg")),
                        key=os.path.getmtime)
        for old in photos[:-KEEP_PHOTOS]:
            try:
                os.remove(old)
            except OSError:
                pass

    # ------------------------------------------------------------ watching

    @staticmethod
    def _size(path: str) -> int:
        try:
            return os.path.getsize(path)
        except OSError:
            return 0

    @staticmethod
    def _removable() -> set:
        try:
            return {p.mountpoint for p in psutil.disk_partitions(all=False) if "removable" in p.opts}
        except Exception:
            return set()

    def _check_signin(self) -> None:
        """At most one wrong-password alert (and photo) every two minutes; any
        further failures in that window are counted into the next one."""
        size = self._size(SIGNIN_LOG)
        if ops._locked_now():
            self._locked_at = time.time()
        if size > self._signin_size:
            new = max(1, (size - self._signin_size) // 6)   # one "fail" line is 6 bytes
            # Only failures at the lock screen count. Programs on an unlocked
            # laptop fail sign-ins too (Chrome tests for a blank password this
            # way), and those are not someone trying to get in. 60 s of grace
            # covers a wrong attempt followed by a quick correct one.
            if time.time() - self._locked_at <= 60:
                self._signin_held += new
        self._signin_size = size
        if self._signin_held and self.on("failed_login") and time.time() - self._signin_last >= 120:
            n, self._signin_held, self._signin_last = self._signin_held, 0, time.time()
            self.raise_alert("failed_login", "Someone typed a wrong password on the laptop."
                             if n == 1 else f"{n} wrong passwords were typed on the laptop.", photo=True)

    def _check_usb(self) -> None:
        now = self._removable()
        for drive in sorted(now - self._drives):
            if self.on("usb"):
                label = ""
                try:
                    total = psutil.disk_usage(drive).total
                    label = f", {total / 1e9:.0f} GB"
                except OSError:
                    pass
                self.raise_alert("usb", f"A USB drive was plugged in as {drive.rstrip(chr(92))}{label}.")
        self._drives = now

    def _check_wifi(self) -> None:
        if time.time() - self._last_wifi_check < 15:
            return
        self._last_wifi_check = time.time()
        ssid = ops.wifi_ssid()
        if ssid and ssid != self._last_ssid and self.on("wifi"):
            known = set(self.agent.cfg.get("known_ssids") or []) | set(self.agent.cfg.get("portal_ssids") or []) \
                | set(self.agent.cfg.get("fallback_ssids") or [])
            if known and ssid not in known:
                locked = False
                if self.agent.cfg.get("lock_on_unknown_wifi"):
                    locked = ops.lock()[0]
                self.raise_alert("wifi", f"The laptop joined an unknown Wi-Fi network: {ssid}."
                                 + (" It locked itself." if locked else ""))
        self._last_ssid = ssid or self._last_ssid

    def run(self) -> None:
        while not self._stop.wait(2):
            for check in (self._check_signin, self._check_usb, self._check_wifi):
                try:
                    check()
                except Exception as exc:   # a watcher must never stop the others
                    self.agent._log("alert check failed:", exc)
