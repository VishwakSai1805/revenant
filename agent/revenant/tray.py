"""The icon near the clock: shows that Revenant is running and lets you see
what it has done, pause remote control, or quit. Windows only; optional."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time

from PIL import Image, ImageDraw

PHOSPHOR = (190, 235, 211, 255)
DIM = (130, 130, 130, 255)
INK = (14, 42, 38, 255)


def _icon(active: bool) -> Image.Image:
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    color = PHOSPHOR if active else DIM
    # The app's pulse line, as on the phone. Grey while paused.
    d.ellipse((1, 1, 63, 63), fill=INK)
    d.line([(9.5, 37.9), (23.3, 37.9), (26.6, 32.8), (29.9, 37.9), (32.9, 37.9), (36.8, 15.4), (41.3, 48.6), (44.9, 37.9), (47.6, 37.9), (50.6, 33.4), (53.9, 37.9), (54.5, 37.9)], fill=color, width=5)
    return img


class Tray:
    def __init__(self, agent) -> None:
        self.agent = agent
        self.icon = None

    def start(self) -> bool:
        try:
            import pystray
        except ImportError:
            return False
        item, menu = pystray.MenuItem, pystray.Menu
        self.icon = pystray.Icon(
            "Revenant", _icon(True), self._title(),
            menu=menu(
                item(lambda _: self._status(), None, enabled=False),
                menu.SEPARATOR,
                item("Show recent activity", self._show_activity, default=True),
                item("Pause remote control", self._toggle_pause, checked=lambda _: self.agent.paused.is_set()),
                menu.SEPARATOR,
                item("Quit Revenant", self._quit),
            ))
        threading.Thread(target=self.icon.run, name="tray", daemon=True).start()
        return True

    def refresh(self) -> None:
        if self.icon:
            self.icon.icon = _icon(not self.agent.paused.is_set())
            self.icon.title = self._title()
            self.icon.update_menu()

    def stop(self) -> None:
        if self.icon:
            try:
                self.icon.stop()
            except Exception:
                pass

    # -- menu
    def _title(self) -> str:
        return "Revenant: " + self._status()

    def _status(self) -> str:
        if not self.agent.paired:
            return "no phone linked"
        name = (self.agent.ident.get("phone") or {}).get("name") or "your phone"
        if self.agent.paused.is_set():
            return f"paused, commands from {name} wait"
        return f"linked to {name}"

    def _toggle_pause(self, *_):
        if self.agent.paused.is_set():
            self.agent.resume()
        else:
            self.agent.pause()
        self.refresh()

    def _show_activity(self, *_):
        data = self.agent.audit.tail(200)
        lines = ["Revenant: everything this laptop did for your phone, newest last.",
                 "Each entry is chained to the one before by its hash, so edits show up.", ""]
        for entry in data["entries"]:
            try:
                n, ts, kind, detail = json.loads(entry["b"])
                stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts / 1000))
                lines.append(f"{n:>6}  {stamp}  {kind:<18} {json.dumps(detail, ensure_ascii=False)}")
            except Exception:
                lines.append("   ???  unreadable entry")
        lines.append("")
        lines.append(f"Record intact: {data['total']} entries, every hash checks out." if data["intact"]
                     else f"RECORD BROKEN at entry {data['broken_at']}: part of the history was edited or removed.")
        path = os.path.join(tempfile.gettempdir(), "revenant-activity.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        os.startfile(path)  # type: ignore[attr-defined]

    def _quit(self, *_):
        self.agent.stop()
