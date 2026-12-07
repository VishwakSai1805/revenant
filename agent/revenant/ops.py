"""What the agent can actually do to the laptop: power, telemetry, shell."""
from __future__ import annotations

import base64
import io
import os
import platform
import socket
import subprocess
import threading
import time

import psutil

IS_WIN = os.name == "nt"
# Off Windows (development, tests) power actions are reported, not performed.
DRY = (not IS_WIN) or os.environ.get("REVENANT_DRY") == "1"
NO_WINDOW = 0x08000000 if IS_WIN else 0


def _run(argv: list[str], timeout: float = 20.0) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout,
                           creationflags=NO_WINDOW)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        return 1, "timed out"
    except OSError as exc:
        return 1, str(exc)


# ---------------------------------------------------------------- power

def lock() -> tuple[bool, str]:
    if DRY:
        return True, "simulated"
    import ctypes
    ok = bool(ctypes.windll.user32.LockWorkStation())
    return ok, "" if ok else "Windows refused to lock the session"


def sleep_states() -> dict:
    """Which low-power states this machine has. Modern Standby laptops report
    no S3 at all; on those, asking for classic sleep falls through to hibernate."""
    if not IS_WIN:
        return {"s3": False, "modern": False, "hibernate": False}
    import ctypes
    caps = (ctypes.c_ubyte * 128)()  # SYSTEM_POWER_CAPABILITIES, read as bytes
    if not ctypes.windll.powrprof.GetPwrCapabilities(ctypes.byref(caps)):
        return {"s3": True, "modern": False, "hibernate": False}
    # Offsets: SystemS3 = 5, SystemS4 = 6, HiberFilePresent = 8, AoAc = 20.
    return {"s3": bool(caps[5]), "modern": bool(caps[20]),
            "hibernate": bool(caps[6]) and bool(caps[8])}


def sleep() -> tuple[bool, str]:
    if DRY:
        return True, "simulated"
    import ctypes
    if not sleep_states()["s3"]:
        # Modern Standby: the machine sleeps when its screen goes off.
        return display_off()
    # SetSuspendState(Hibernate=False, Force=False, WakeupEventsDisabled=False).
    # Wake events stay enabled so wake timers and USB wake keep working.
    ok = bool(ctypes.windll.powrprof.SetSuspendState(0, 0, 0))
    return ok, "" if ok else "Windows refused to sleep"


def hibernate() -> tuple[bool, str]:
    if DRY:
        return True, "simulated"
    code, out = _run(["shutdown", "/h"])
    return code == 0, out


def shutdown(delay: int) -> tuple[bool, str]:
    if DRY:
        return True, "simulated"
    code, out = _run(["shutdown", "/s", "/t", str(delay), "/c",
                      "Revenant: shutdown requested from your phone"])
    return code == 0, out


def restart(delay: int) -> tuple[bool, str]:
    if DRY:
        return True, "simulated"
    code, out = _run(["shutdown", "/r", "/t", str(delay), "/c",
                      "Revenant: restart requested from your phone"])
    return code == 0, out


def abort_shutdown() -> tuple[bool, str]:
    if DRY:
        return True, "simulated"
    code, out = _run(["shutdown", "/a"])
    return code == 0, out


def display_off() -> tuple[bool, str]:
    if DRY:
        return True, "simulated"
    import ctypes
    HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER = 0xFFFF, 0x0112, 0xF170
    ctypes.windll.user32.PostMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, 2)
    return True, ""


# ---------------------------------------------------------------- waking

class WakeTimer:
    """A Windows timer that can bring the machine out of sleep or hibernate.

    Nothing has to be waiting on it: when it comes due, Windows resumes, the
    agent's loop starts running again and checks the relay. Windows then goes
    back to sleep by itself after its unattended idle timeout unless the agent
    asks it to stay up. Whether the wake actually happens is up to Windows
    ("Allow wake timers", off on battery by default) and the firmware.
    """

    def __init__(self):
        self.handle = None
        self.supported = None   # None until first armed
        self.due = 0.0

    def arm(self, seconds: float) -> bool:
        self.due = time.time() + seconds
        if not IS_WIN:
            self.supported = False
            return False
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        if self.handle is None:
            k32.CreateWaitableTimerW.restype = wintypes.HANDLE
            k32.CreateWaitableTimerW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
            self.handle = k32.CreateWaitableTimerW(None, True, None)
            if not self.handle:
                self.supported = False
                return False
        k32.SetWaitableTimer.restype = wintypes.BOOL
        k32.SetWaitableTimer.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_longlong),
                                         wintypes.LONG, ctypes.c_void_p, ctypes.c_void_p,
                                         wintypes.BOOL]
        # Absolute UTC time in 100 ns units since 1601, so time spent asleep counts.
        due = ctypes.c_longlong(int((self.due + 11644473600) * 10_000_000))
        ctypes.set_last_error(0)
        ok = k32.SetWaitableTimer(self.handle, ctypes.byref(due), 0, None, None, True)
        # ERROR_NOT_SUPPORTED (50): timer set, but this system will not wake for it.
        self.supported = bool(ok) and ctypes.get_last_error() != 50
        return self.supported


def keep_awake(system: bool, display: bool) -> None:
    """Asks Windows not to sleep (and optionally not to blank the screen) until
    told otherwise. Must be called from the same long-lived thread each time."""
    if not IS_WIN:
        return
    import ctypes
    ES_CONTINUOUS, ES_SYSTEM_REQUIRED, ES_DISPLAY_REQUIRED = 0x80000000, 0x1, 0x2
    fn = ctypes.windll.kernel32.SetThreadExecutionState
    fn.argtypes = [ctypes.c_uint]
    fn(ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if system else 0) | (ES_DISPLAY_REQUIRED if display else 0))


def nudge_display() -> None:
    """Turns the screen on after a timer wake by pressing F15, a key no
    keyboard has and no program uses. It lands on the lock screen if locked."""
    if DRY:
        return
    import ctypes
    VK_F15, KEYUP = 0x7E, 0x2
    ctypes.windll.user32.keybd_event(VK_F15, 0, 0, 0)
    ctypes.windll.user32.keybd_event(VK_F15, 0, KEYUP, 0)


# ---------------------------------------------------------------- telemetry

_wifi_cache = {"at": 0.0, "ssid": None}


def wifi_ssid() -> str | None:
    """Name of the connected Wi-Fi network, cached for 15 s."""
    if not IS_WIN:
        return None
    if time.time() - _wifi_cache["at"] < 15:
        return _wifi_cache["ssid"]
    ssid = None
    code, out = _run(["netsh", "wlan", "show", "interfaces"], timeout=8)
    if code == 0:
        for line in out.splitlines():
            key, _, value = line.partition(":")
            if key.strip().upper() == "SSID" and value.strip():
                ssid = value.strip()
                break
    _wifi_cache.update(at=time.time(), ssid=ssid)
    return ssid


def session_locked(names: set[str]) -> bool:
    # LogonUI.exe runs exactly while the lock or sign-in screen is showing.
    return IS_WIN and "logonui.exe" in names


def vitals() -> dict:
    procs = []
    names = set()
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
        info = p.info
        name = info.get("name") or "?"
        names.add(name.lower())
        mem = info.get("memory_info")
        procs.append({
            "pid": info["pid"],
            "name": name,
            "cpu": round((info.get("cpu_percent") or 0.0) / max(1, psutil.cpu_count() or 1), 1),
            "mem": mem.rss if mem else 0,
        })
    idle_names = {"system idle process", "idle"}
    busiest = sorted((p for p in procs if p["name"].lower() not in idle_names),
                     key=lambda p: (p["cpu"], p["mem"]), reverse=True)[:6]

    vm = psutil.virtual_memory()
    try:
        disk = psutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\" if IS_WIN else "/")
        disk_info = {"free": disk.free, "total": disk.total}
    except OSError:
        disk_info = None
    bat = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None

    return {
        "host": socket.gethostname(),
        "os": platform.system() + " " + platform.release(),
        "locked": session_locked(names),
        "cpu": psutil.cpu_percent(interval=None),
        "mem": {"used": vm.total - vm.available, "total": vm.total},
        "disk": disk_info,
        "battery": None if bat is None else {"pct": round(bat.percent), "plugged": bool(bat.power_plugged)},
        "ssid": wifi_ssid(),
        "up_s": int(time.time() - psutil.boot_time()),
        "procs": busiest,
    }


def kill(pid: int) -> tuple[bool, str]:
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.terminate()
        return True, name
    except psutil.Error as exc:
        return False, str(exc)


# ---------------------------------------------------------------- remote desktop

def rustdesk_info() -> dict:
    """Finds a RustDesk install and reports its ID. Revenant does not carry the
    desktop session itself; RustDesk does, with its own end-to-end encryption."""
    exe = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "RustDesk", "rustdesk.exe")
    if not IS_WIN or not os.path.exists(exe):
        return {"installed": False}
    code, out = _run([exe, "--get-id"], timeout=10)
    first = out.strip().splitlines()[0].strip() if out.strip() else ""
    running = any((p.info.get("name") or "").lower() == "rustdesk.exe"
                  for p in psutil.process_iter(["name"]))
    return {"installed": True, "id": first if first.isdigit() else None, "running": running}


# ---------------------------------------------------------------- known folders

_KNOWN = {"Desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
          "Documents": "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
          "Downloads": "374DE290-123F-4565-9164-39C4925E467B"}


def known_folder(name: str) -> str | None:
    """Where Windows actually keeps a user folder, following OneDrive redirection."""
    if not IS_WIN:
        return None
    import ctypes
    import uuid
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("a", ctypes.c_ulong), ("b", ctypes.c_ushort),
                    ("c", ctypes.c_ushort), ("d", ctypes.c_ubyte * 8)]

    guid = GUID.from_buffer_copy(uuid.UUID(_KNOWN[name]).bytes_le)
    out = ctypes.c_wchar_p()
    shell32 = ctypes.windll.shell32
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD,
                                             wintypes.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
    if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out)) != 0:
        return None
    try:
        return out.value if out.value and os.path.isdir(out.value) else None
    finally:
        ctypes.windll.ole32.CoTaskMemFree(out)


# ---------------------------------------------------------------- clipboard

_fake_clip = {"text": ""}   # stands in for the clipboard off Windows (tests)
CLIP_MAX = 50_000


def clip_get() -> str:
    if not IS_WIN:
        return _fake_clip["text"]
    import ctypes
    from ctypes import wintypes
    u32, k32 = ctypes.windll.user32, ctypes.windll.kernel32
    u32.GetClipboardData.restype = wintypes.HANDLE
    k32.GlobalLock.restype = ctypes.c_void_p
    k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    for _ in range(20):
        if u32.OpenClipboard(None):
            break
        time.sleep(0.05)
    else:
        raise OSError("the laptop's clipboard is busy; try again")
    try:
        handle = u32.GetClipboardData(13)   # CF_UNICODETEXT
        if not handle:
            return ""
        ptr = k32.GlobalLock(handle)
        try:
            return ctypes.wstring_at(ptr)[:CLIP_MAX] if ptr else ""
        finally:
            k32.GlobalUnlock(handle)
    finally:
        u32.CloseClipboard()


def clip_set(text: str) -> None:
    if not IS_WIN:
        _fake_clip["text"] = text
        return
    # Windows only lets a program with a window own the clipboard, and the
    # agent has none, so PowerShell (which does) places the text.
    p = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "[Console]::InputEncoding=[Text.Encoding]::UTF8; "
         "Set-Clipboard -Value ([Console]::In.ReadToEnd())"],
        input=text.encode("utf-8"), capture_output=True, timeout=20, creationflags=NO_WINDOW)
    if p.returncode:
        raise OSError("Windows refused to set the clipboard")


# ---------------------------------------------------------------- screen view

class ScreenLocked(Exception):
    pass


FRAME_BUDGET = 58_000   # JPEG bytes; two layers of base64 must fit one relay envelope


def _locked_now() -> bool:
    return any((p.info.get("name") or "").lower() == "logonui.exe"
               for p in psutil.process_iter(["name"]))


def screen_frame(width: int) -> dict:
    """One JPEG of the primary display, with the pointer marked, sized to fit
    a single relay envelope. Refuses at the lock screen, which Windows keeps
    out of reach of ordinary programs."""
    if not IS_WIN:
        raise RuntimeError("screen view needs Windows")
    if _locked_now():
        raise ScreenLocked()
    import ctypes
    from ctypes import wintypes
    from PIL import Image, ImageDraw, ImageGrab
    try:
        img = ImageGrab.grab().convert("RGB")
    except OSError as exc:
        raise ScreenLocked() from exc
    full_w, full_h = img.size
    pt = wintypes.POINT()
    if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
        r = max(7, full_w // 180)
        ImageDraw.Draw(img).ellipse((pt.x - r, pt.y - r, pt.x + r, pt.y + r),
                                    outline=(255, 70, 70), width=max(2, r // 3))
    width = max(480, min(1600, int(width)))
    data, small = b"", img
    for w in (width, int(width * 0.8), int(width * 0.62)):
        small = img.resize((w, max(1, full_h * w // full_w)), Image.LANCZOS) if w < full_w else img
        for q in (60, 45, 32, 22):
            buf = io.BytesIO()
            small.save(buf, "JPEG", quality=q, optimize=True)
            data = buf.getvalue()
            if len(data) <= FRAME_BUDGET:
                return {"img": base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii"),
                        "w": small.width, "h": small.height, "q": q}
    raise RuntimeError("the screen is too detailed to send right now")


_VK = {"enter": 0x0D, "backspace": 0x08, "tab": 0x09, "esc": 0x1B, "space": 0x20,
       "delete": 0x2E, "home": 0x24, "end": 0x23, "left": 0x25, "up": 0x26, "right": 0x27,
       "down": 0x28, "win": 0x5B, "ctrl": 0x11, "alt": 0x12, "shift": 0x10, "f5": 0x74}


def screen_input(a: dict) -> None:
    """Mouse and keyboard on the primary display. Positions arrive as 0..1 of
    the frame, so they do not depend on the size the phone shows it at."""
    if not IS_WIN:
        raise RuntimeError("screen view needs Windows")
    if _locked_now():
        raise ScreenLocked()
    import ctypes
    from ctypes import wintypes

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("extra", ctypes.c_size_t)]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("extra", ctypes.c_size_t)]

    class _U(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", _U)]

    def mouse(x, y, flags, data=0):
        i = INPUT(type=0)
        i.u.mi = MOUSEINPUT(x, y, data & 0xFFFFFFFF, flags, 0, 0)
        return i

    def key(vk=0, scan=0, flags=0):
        i = INPUT(type=1)
        i.u.ki = KEYBDINPUT(vk, scan, flags, 0, 0)
        return i

    def unit(v):
        try:
            return min(1.0, max(0.0, float(v)))
        except (TypeError, ValueError):
            raise ValueError("bad position")

    MOVE, LDOWN, LUP, RDOWN, RUP, WHEEL, ABS = 0x1, 0x2, 0x4, 0x8, 0x10, 0x800, 0x8000
    KEYUP, UNICODE = 0x2, 0x4
    kind = a.get("kind")
    ev = []
    if kind in ("click", "double", "right"):
        x, y = int(unit(a.get("x")) * 65535), int(unit(a.get("y")) * 65535)
        ev.append(mouse(x, y, MOVE | ABS))
        down, up = (RDOWN, RUP) if kind == "right" else (LDOWN, LUP)
        for _ in range(2 if kind == "double" else 1):
            ev += [mouse(x, y, down | ABS), mouse(x, y, up | ABS)]
    elif kind == "scroll":
        steps = max(-20, min(20, int(a.get("dy", 0))))
        ev.append(mouse(0, 0, WHEEL, steps * 120))
    elif kind == "text":
        text = str(a.get("text", ""))[:2000]
        for ch in text:
            if ch == "\n":
                ev += [key(0x0D), key(0x0D, flags=KEYUP)]
                continue
            raw = ch.encode("utf-16-le")
            for i in range(0, len(raw), 2):
                code = int.from_bytes(raw[i:i + 2], "little")
                ev += [key(scan=code, flags=UNICODE), key(scan=code, flags=UNICODE | KEYUP)]
    elif kind == "key":
        names = str(a.get("key", "")).lower().split("+")
        vks = []
        for n in names:
            if n in _VK:
                vks.append(_VK[n])
            elif len(n) == 1 and n.isalnum():
                vks.append(ord(n.upper()))
            else:
                raise ValueError("unknown key " + n)
        ev += [key(v) for v in vks] + [key(v, flags=KEYUP) for v in reversed(vks)]
    else:
        raise ValueError("unknown input")
    arr = (INPUT * len(ev))(*ev)
    if ctypes.windll.user32.SendInput(len(ev), arr, ctypes.sizeof(INPUT)) != len(ev):
        raise OSError("Windows blocked the input (an admin window may be in front)")


def _dpi_aware() -> None:
    """Screen positions in real pixels, so the pointer matches the screenshot."""
    import ctypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


if IS_WIN:
    _dpi_aware()


# ---------------------------------------------------------------- files

class Files:
    """File access for the phone, fenced to the folders named in config.json.
    Every path is resolved (symlinks and ".." included) before the fence check,
    and incoming files can only land in one inbox folder under a bare name."""

    CHUNK = 48 * 1024
    # Names Windows treats as devices, with or without an extension.
    RESERVED = ({"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)}
                | {f"lpt{i}" for i in range(1, 10)})

    def __init__(self, cfg: dict):
        home = os.path.expanduser("~")
        # The real Desktop, Documents and Downloads, wherever Windows keeps them
        # (OneDrive moves Desktop and Documents into its own folder).
        roots = cfg.get("file_roots") or [known_folder(k) or os.path.join(home, k)
                                          for k in ("Desktop", "Documents", "Downloads")]
        self.roots = [os.path.realpath(r) for r in roots if os.path.isdir(r)]
        self.inbox = os.path.realpath(cfg.get("file_inbox") or os.path.join(
            known_folder("Downloads") or os.path.join(home, "Downloads"), "Revenant"))
        self.max_mb = int(cfg.get("file_max_mb", 25))
        self.max_bytes = self.max_mb * 1024 * 1024

    def _inside(self, path: str) -> str:
        real = os.path.realpath(path)
        probe = os.path.normcase(real)   # Windows paths are case-insensitive
        for root in self.roots:
            fence = os.path.normcase(root)
            try:
                if os.path.commonpath([probe, fence]) == fence:
                    return real
            except ValueError:   # different drives
                continue
        raise PermissionError("that path is outside the shared folders")

    def list(self, path: str) -> dict:
        if not path:
            return {"path": "", "parent": "", "more": False,
                    "entries": [{"name": os.path.basename(r) or r, "dir": True, "path": r}
                                for r in self.roots]}
        real = self._inside(path)
        entries = []
        with os.scandir(real) as it:
            for e in it:
                try:
                    st = e.stat()
                    entries.append({"name": e.name, "dir": e.is_dir(), "size": st.st_size,
                                    "mtime": int(st.st_mtime * 1000),
                                    "path": os.path.join(real, e.name)})
                except OSError:
                    continue
        entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
        parent = os.path.dirname(real)
        is_root = os.path.normcase(real) in {os.path.normcase(r) for r in self.roots}
        return {"path": real, "parent": "" if is_root else parent,
                "entries": entries[:300], "more": len(entries) > 300}

    def read(self, path: str, offset: int) -> dict:
        import hashlib
        real = self._inside(path)
        if not os.path.isfile(real):
            raise ValueError("that is not a file")
        size = os.path.getsize(real)
        if size > self.max_bytes:
            raise ValueError(f"that file is over the {self.max_mb} MB limit")
        out = {"size": size}
        with open(real, "rb") as fh:
            if offset == 0:
                digest = hashlib.sha256()
                for block in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(block)
                out["sha256"] = digest.hexdigest()
            fh.seek(max(0, offset))
            data = fh.read(self.CHUNK)
        out["data"] = base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
        out["eof"] = offset + len(data) >= size
        return out

    def write(self, name: str, offset: int, data: str, final: bool, sha256: str) -> dict:
        import hashlib
        safe = os.path.basename(name.replace("\\", "/")).strip().strip(".")
        if not safe or any(c in safe for c in '<>:"|?*') or any(ord(c) < 32 for c in safe):
            raise ValueError("that file name cannot be used on the laptop")
        if safe.split(".")[0].strip().lower() in self.RESERVED:
            raise ValueError("that file name cannot be used on the laptop")
        os.makedirs(self.inbox, exist_ok=True)
        part = os.path.join(self.inbox, safe + ".part")
        try:
            raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        except Exception as exc:
            raise ValueError("bad file data") from exc
        have = os.path.getsize(part) if os.path.exists(part) else 0
        if offset != 0 and offset != have:
            raise ValueError("pieces arrived out of order; send the file again")
        if offset + len(raw) > self.max_bytes:
            raise ValueError(f"that file is over the {self.max_mb} MB limit")
        with open(part, "wb" if offset == 0 else "ab") as fh:
            fh.write(raw)
        if not final:
            return {"have": offset + len(raw)}
        digest = hashlib.sha256()
        with open(part, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                digest.update(block)
        if digest.hexdigest() != sha256:
            os.remove(part)
            raise ValueError("the file arrived damaged and was discarded")
        stem, ext = os.path.splitext(safe)
        target, n = os.path.join(self.inbox, safe), 1
        while os.path.exists(target):
            target = os.path.join(self.inbox, f"{stem} ({n}){ext}")
            n += 1
        os.replace(part, target)
        return {"saved": target}


# ---------------------------------------------------------------- shell

class Shell:
    """Runs one command at a time through PowerShell and remembers the
    working directory between commands. Not an interactive terminal."""

    MARK = "<<RV-CWD>>"
    MAX_OUT = 40_000

    def __init__(self):
        self.cwd = os.path.expanduser("~")
        self._lock = threading.Lock()

    def run(self, command: str, timeout: float) -> dict:
        with self._lock:
            if not os.path.isdir(self.cwd):
                self.cwd = os.path.expanduser("~")
            if IS_WIN:
                script = ("$ProgressPreference='SilentlyContinue';"
                          "[Console]::OutputEncoding=[Text.Encoding]::UTF8;\n"
                          + command +
                          "\nWrite-Output ('" + self.MARK + "' + (Get-Location).Path)")
                encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
                argv = ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
                        "-EncodedCommand", encoded]
            else:
                argv = ["/bin/sh", "-c",
                        command + "\nprintf '\\n" + self.MARK + "%s\\n' \"$PWD\""]
            started = time.time()
            timed_out = False
            try:
                p = subprocess.run(argv, cwd=self.cwd, capture_output=True,
                                   timeout=timeout, creationflags=NO_WINDOW)
                out, err, code = p.stdout, p.stderr, p.returncode
            except subprocess.TimeoutExpired as exc:
                out, err, code, timed_out = exc.stdout or b"", exc.stderr or b"", None, True
            except OSError as exc:
                return {"out": str(exc), "code": None, "cwd": self.cwd,
                        "ms": 0, "truncated": False, "timed_out": False}

            text = out.decode("utf-8", "replace")
            lines = text.splitlines()
            for i in range(len(lines) - 1, -1, -1):
                if lines[i].startswith(self.MARK):
                    new_cwd = lines[i][len(self.MARK):].strip()
                    if os.path.isdir(new_cwd):
                        self.cwd = new_cwd
                    del lines[i]
                    break
            text = "\n".join(lines).rstrip()
            err_text = err.decode("utf-8", "replace").strip()
            if err_text:
                text = (text + "\n" + err_text).strip()
            truncated = len(text) > self.MAX_OUT
            if truncated:
                text = text[-self.MAX_OUT:]
            return {"out": text, "code": code, "cwd": self.cwd,
                    "ms": int((time.time() - started) * 1000),
                    "truncated": truncated, "timed_out": timed_out}
