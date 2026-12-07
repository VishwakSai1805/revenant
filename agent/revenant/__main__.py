"""Command line for the Revenant laptop agent.

  python -m revenant pair            link a phone, then offer autostart and sign-in alerts
  python -m revenant run             run the agent
  python -m revenant status          link state, settings, record integrity
  python -m revenant audit [-n 20]   verify the record and print the newest entries
  python -m revenant unpair          forget the phone and delete the relay mailbox
  python -m revenant autostart on    start the agent whenever you sign in to Windows
  python -m revenant autostart off
  python -m revenant alerts-setup    once, as admin: report wrong passwords to the agent
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import protocol as P
from .agent import VERSION, Agent
from .relay import RelayError
from .store import DEFAULT_CONFIG, IS_WIN, Store

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _say(*parts) -> None:
    line = " ".join(str(p) for p in parts)
    try:
        print(line, flush=True)
    except Exception:
        pass  # pythonw has no console


def _logger(store: Store):
    path = store.path("agent.log")

    def log(*parts) -> None:
        line = time.strftime("%Y-%m-%d %H:%M:%S ") + " ".join(str(p) for p in parts)
        _say(line)
        try:
            if os.path.exists(path) and os.path.getsize(path) > 1_000_000:
                os.replace(path, path + ".old")
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass
    return log


def _locked_agent() -> Agent:
    store = Store()
    if not store.acquire_lock():
        sys.exit("Another Revenant agent is already running for this user. "
                 "Stop it first (Task Manager: revenant-agent.exe or pythonw.exe), then try again.")
    return Agent(store, log=_logger(store))


def _show_qr(url: str, code: str, store: Store) -> str | None:
    """Writes the QR code to a local page and opens it. Returns the page path."""
    page = None
    try:
        import qrcode
        import qrcode.image.svg
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=3)
        qr.add_data(url)
        qr.make(fit=True)
        svg = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage).to_string().decode("utf-8")
        page = store.path("pair.html")
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(
                "<!doctype html><meta charset=utf-8><title>Link a phone to Revenant</title>"
                "<style>body{font:18px/1.5 system-ui;background:#CBD8D0;color:#13201C;"
                "display:grid;place-items:center;min-height:100vh;margin:0;text-align:center}"
                "svg{width:min(70vmin,460px);height:auto;background:#fff;padding:12px}"
                "p{max-width:34ch;margin:1em auto}</style>"
                "<div><h1>Link a phone</h1>" + svg +
                "<p>Open the Revenant app on your phone and tap <b>Scan the laptop's code</b>. "
                "The code works once and expires in ten minutes. Close this page afterwards.</p></div>")
        import webbrowser
        webbrowser.open("file:///" + page.replace("\\", "/"))
        try:
            qr.print_ascii(invert=True)
        except Exception:
            pass
    except ImportError:
        _say("(Install the 'qrcode' package to get a scannable code.)")
    _say("\nPairing code, if you would rather paste it into the app:\n\n  " + code + "\n")
    return page


def cmd_pair(args) -> None:
    agent = _locked_agent()
    agent.ensure_identity()
    if agent.paired:
        name = agent.ident["phone"].get("name") or "a phone"
        answer = input(f"Already linked to {name}. Linking a new phone replaces it. Continue? [y/N] ")
        if answer.strip().lower() != "y":
            return
    code = agent.start_pairing()
    agent.connect()
    try:
        agent.relay.open()
    except RelayError as exc:
        sys.exit(f"Could not reach the relay, so pairing cannot start: {exc}")
    url = agent.cfg["app_url"].rstrip("/") + "/#p=" + code
    if (agent.cfg["relay_url"], agent.cfg["relay_key"]) != (DEFAULT_CONFIG["relay_url"], DEFAULT_CONFIG["relay_key"]):
        # A self-hosted relay: the phone learns where it is from the code itself.
        from urllib.parse import quote
        url += "&r=" + quote(agent.cfg["relay_url"], safe="") + "&k=" + quote(agent.cfg["relay_key"], safe="")
    page = _show_qr(url, code, agent.store)
    _say("Waiting for the phone. Press Ctrl+C to cancel.")

    def paired(sas: str) -> None:
        if page and os.path.exists(page):
            try:
                os.remove(page)
            except OSError:
                pass
        _say(f"\nPhone linked. Both screens should now show the code {sas[:3]} {sas[3:]}.")
        _say(f"If the phone shows a different code, run: {_self_command()} unpair\n")
        linked.append(sas)
        agent.stop()

    linked: list[str] = []
    agent.on_paired = paired
    try:
        _run_loop(agent)
    finally:
        # The page holds the one-time pairing secret; never leave it behind.
        if page and os.path.exists(page):
            try:
                os.remove(page)
            except OSError:
                pass
    if linked:
        _finish_setup(agent.store)


def _ask(question: str, default: bool) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    try:
        answer = input(f"{question} {hint} ").strip().lower()
    except EOFError:
        return default
    return default if not answer else answer.startswith("y")


def _self_command() -> str:
    return "revenant" if getattr(sys, "frozen", False) else "python -m revenant"


def _finish_setup(store: Store) -> None:
    """Right after pairing: offer autostart and sign-in alerts, then hand the
    agent over to a background process (or keep it in this window)."""
    background = IS_WIN and _ask("Run Revenant in the background and start it whenever you sign in?", True)
    if background:
        _set_autostart(True)
    if IS_WIN and _ask("Alert your phone when someone types a wrong password at the lock screen?\n"
                       "  Windows will ask for administrator permission once.", True):
        _alerts_setup_elevated()
    if background:
        store.release_lock()
        _start_background()
        _say("\nAll set. Revenant is running in the background; you can close this window.")
        return
    _say("\nRevenant is running in this window. Closing it stops Revenant."
         f"\nTo run it in the background later: {_self_command()} autostart on")
    _run_loop(Agent(store, log=_logger(store)))


def _agent_command() -> list[str]:
    """The windowless agent: revenant-agent.exe when installed, pythonw otherwise."""
    if getattr(sys, "frozen", False):
        return [os.path.join(os.path.dirname(sys.executable), "revenant-agent.exe")]
    exe = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return [exe if os.path.exists(exe) else sys.executable, "-m", "revenant", "run"]


def _start_background() -> None:
    import subprocess
    flags = 0x00000008 | 0x00000200 | 0x08000000  # DETACHED_PROCESS | NEW_PROCESS_GROUP | NO_WINDOW
    subprocess.Popen(_agent_command(), creationflags=flags, close_fds=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _alerts_setup_elevated() -> None:
    """Run `alerts-setup` as administrator through the normal Windows prompt,
    wait for it, and report the outcome here."""
    import ctypes
    from ctypes import wintypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        try:
            cmd_alerts_setup(None)
        except SystemExit as exc:
            _say(str(exc))
        return
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, "alerts-setup"
    else:
        exe, params = sys.executable, "-m revenant alerts-setup"

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                    ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                    ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                    ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
    info.lpVerb, info.lpFile, info.lpParameters, info.nShow = "runas", exe, params, 0
    if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(info)) or not info.hProcess:
        _say(f"Skipped: administrator permission was not given. Later, from an administrator "
             f"terminal: {_self_command()} alerts-setup")
        return
    kernel32 = ctypes.windll.kernel32
    kernel32.WaitForSingleObject(info.hProcess, 120_000)
    code = wintypes.DWORD(1)
    kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
    kernel32.CloseHandle(info.hProcess)
    if code.value == 0:
        _say("Sign-in alerts are on. Test them: lock the laptop and type a wrong password once.")
    else:
        _say(f"Sign-in alerts could not be set up. Try from an administrator terminal: "
             f"{_self_command()} alerts-setup")


def _run_loop(agent: Agent) -> None:
    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop()
        _say("Stopped.")


def cmd_run(args) -> None:
    agent = _locked_agent()
    if not agent.ident:
        sys.exit("No identity yet. Run: python -m revenant pair")
    if IS_WIN and agent.cfg.get("tray", True):
        from .tray import Tray
        tray = Tray(agent)
        if tray.start():
            agent.tray = tray
    _say(f"Revenant agent {VERSION} running." +
         ("" if agent.paired else " No phone linked yet; run 'pair' to link one."))
    _run_loop(agent)


def cmd_status(args) -> None:
    store = Store()
    agent = Agent(store)
    intact, entries, bad = agent.audit.verify()
    cfg = dict(agent.cfg)
    out = {
        "version": VERSION,
        "home": store.home,
        "link": agent.link_summary(),
        "record": {"entries": entries, "intact": intact,
                   "broken_at": None if intact else bad + 1},
        "settings": {k: cfg[k] for k in ("app_url", "relay_url", "shell_enabled",
                                         "watchdog", "portal_command", "fallback_ssids")},
    }
    _say(json.dumps(out, indent=2))


def cmd_audit(args) -> None:
    agent = Agent(Store())
    data = agent.audit.tail(args.n)
    for entry in data["entries"]:
        try:
            n, ts, kind, detail = json.loads(entry["b"])
            stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts / 1000))
            _say(f"{n:>6}  {stamp}  {kind:<18} {json.dumps(detail, ensure_ascii=False)}")
        except Exception:
            _say("   ???  unreadable entry")
    if data["intact"]:
        _say(f"\nRecord intact: {data['total']} entries, every hash checks out.")
    else:
        _say(f"\nRECORD BROKEN at entry {data['broken_at']}. "
             "Something edited or removed part of the history.")
        sys.exit(2)


def cmd_unpair(args) -> None:
    agent = _locked_agent()
    if not agent.ident:
        return _say("Nothing to unlink.")
    agent.connect()
    try:
        agent.relay.close()
        _say("Relay mailbox deleted.")
    except RelayError as exc:
        _say(f"Could not delete the relay mailbox ({exc}). It holds only ciphertext.")
    agent.forget_phone("unpair command")
    # A new mailbox token, so the old phone cannot even reach the new mailbox.
    agent.ident["token"] = P.b64u(os.urandom(P.TOKEN_LEN))
    agent.store.save_identity(agent.ident)
    agent.state.update(last_ctr=0, after=0)
    agent.store.save_state(agent.state)
    _say("Phone forgotten. Run 'pair' to link again.")


def cmd_autostart(args) -> None:
    if not IS_WIN:
        sys.exit("Autostart is only implemented for Windows.")
    _set_autostart(args.mode == "on")


def _set_autostart(on: bool) -> None:
    import subprocess
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if on:
            winreg.SetValueEx(key, "Revenant", 0, winreg.REG_SZ, subprocess.list2cmdline(_agent_command()))
            _say("Revenant will start when you sign in to Windows.")
        else:
            try:
                winreg.DeleteValue(key, "Revenant")
            except FileNotFoundError:
                pass
            _say("Autostart removed.")


SETUP_PS = r"""
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force "$env:ProgramData\Revenant" | Out-Null
$cls = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler
$trigger = New-CimInstance -CimClass $cls -ClientOnly
# Only sign-ins typed at this laptop: 2 = at the keyboard, 7 = unlocking, 11 = cached.
# Network attempts (type 3, other devices on the Wi-Fi) and services are ignored.
$trigger.Subscription = '<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID=4625)]] and *[EventData[Data[@Name="LogonType"]="2" or Data[@Name="LogonType"]="7" or Data[@Name="LogonType"]="11"]]</Select></Query></QueryList>'
$trigger.Enabled = $true
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c echo fail>>"%ProgramData%\Revenant\signin_failures.log"'
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances Parallel
Register-ScheduledTask -TaskName 'FailedSignIn' -TaskPath '\Revenant\' -Trigger $trigger -Action $action -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
"""


def cmd_alerts_setup(args) -> None:
    """Windows only lets administrators read the security log, so a small
    scheduled task, running as SYSTEM, appends a line to a file each time a
    sign-in fails. The agent (an ordinary user process) watches that file."""
    if not IS_WIN:
        sys.exit("alerts-setup is for Windows.")
    import ctypes
    import subprocess
    if not ctypes.windll.shell32.IsUserAnAdmin():
        sys.exit("Run this from an administrator PowerShell (right-click PowerShell, Run as administrator).")
    # The Logon audit subcategory, by GUID so it works in any Windows language.
    r = subprocess.run(["auditpol", "/set", "/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}",
                        "/failure:enable"], capture_output=True, text=True)
    if r.returncode:
        sys.exit("Could not switch on failed sign-in auditing: " + (r.stdout + r.stderr).strip())
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SETUP_PS],
                       capture_output=True, text=True)
    if r.returncode:
        sys.exit("Could not create the scheduled task: " + (r.stdout + r.stderr).strip())
    _say("Done. Wrong passwords at the lock screen will now reach your phone.")
    _say("Test it: lock the laptop, type a wrong password once, then sign in normally.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="revenant", description="Revenant laptop agent")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("pair").set_defaults(fn=cmd_pair)
    sub.add_parser("run").set_defaults(fn=cmd_run)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    audit = sub.add_parser("audit")
    audit.add_argument("-n", type=int, default=20)
    audit.set_defaults(fn=cmd_audit)
    sub.add_parser("unpair").set_defaults(fn=cmd_unpair)
    auto = sub.add_parser("autostart")
    auto.add_argument("mode", choices=["on", "off"])
    auto.set_defaults(fn=cmd_autostart)
    sub.add_parser("alerts-setup").set_defaults(fn=cmd_alerts_setup)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
