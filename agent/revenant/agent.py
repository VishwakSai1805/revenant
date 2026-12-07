"""The agent: reads sealed envelopes from the relay, checks them, acts, answers.

Order of checks for every incoming command, none of which can be skipped:
  1. AES-256-GCM tag    the envelope came from someone holding the session key
  2. Ed25519 signature  the command was signed by the paired phone's key
  3. counter            strictly greater than the last one accepted (no replay)
  4. expiry             not past the time the phone said it stops being valid
  5. allow-list         the operation is one of the names in self._ops
The counter is saved to disk before the command runs, and the command is
written to the audit record before it runs.
"""
from __future__ import annotations

import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import ops, protocol as P
from .audit import AuditLog
from .alerts import Alerts
from .netwatch import NetWatch
from .relay import Relay, RelayError
from .store import Store

VERSION = "0.5.2"

# Operations accepted under the long-term keys alone. These are the ones that
# must work when the laptop cannot take part in a handshake (queued while it
# is asleep) plus the handshake itself. Everything else needs a session.
STATIC_OPS = frozenset({
    "session.open", "ping", "link.revoke", "power.wake", "power.lock", "power.sleep",
    "power.hibernate", "power.shutdown", "power.restart", "power.abort", "power.display_off",
})
SESSION_IDLE_S = 2 * 3600
PAIR_WINDOW_S = 600
MAX_BODY = 110_000


class Agent:
    def __init__(self, store: Store, relay=None, log=None):
        self.store = store
        self.cfg = store.config()
        self.ident = store.load_identity()
        self.state = store.load_state()
        self.audit = AuditLog(store.path("audit.log"))
        self.shell = ops.Shell()
        self.relay = relay
        self.watch: NetWatch | None = None
        self.alerts: Alerts | None = None
        self.on_paired = None
        self._log = log or (lambda *a: None)
        self._stop = threading.Event()
        self.paused = threading.Event()   # set from the tray: hold commands on the relay
        self.tray = None
        self._post_lock = threading.Lock()
        self._keys: tuple[bytes, bytes] | None = None
        self._last_push = 0.0
        self._last_cmd = 0.0
        self._rejects: list[float] = []
        self.files = ops.Files(self.cfg)
        self._shared = None                 # static X25519 secret, kept to mix into sessions
        self._sessions: dict[bytes, dict] = {}   # in memory only, by design
        self._cur_sid = None
        self._last_gone = 0.0
        self._last_screen = 0.0
        self.wake = ops.WakeTimer()
        self._hold_until = 0.0      # a wake request keeps the laptop up until then
        self._checkin_until = 0.0   # after a timer wake, stay up long enough to poll
        self._last_tick = time.time()
        self._awake_flags = None
        self._wake_armed = None
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="shell")
        self._ops = {
            "ping": self._op_ping,
            "sys.info": self._op_info,
            "power.wake": self._op_wake,
            "power.lock": self._op_lock,
            "power.sleep": self._op_sleep,
            "power.hibernate": self._op_hibernate,
            "power.shutdown": self._op_shutdown,
            "power.restart": self._op_restart,
            "power.abort": self._op_abort,
            "power.display_off": self._op_display_off,
            "proc.kill": self._op_kill,
            "net.status": self._op_net,
            "audit.tail": self._op_audit,
            "link.revoke": self._op_revoke,
            "session.open": self._op_session,
            "desktop.info": self._op_desktop,
            # shell.exec is dispatched separately, on a worker thread.
        }
        self._derive()

    # ------------------------------------------------------------ identity

    @property
    def paired(self) -> bool:
        return bool(self.ident and self.ident.get("phone"))

    def ensure_identity(self) -> None:
        if self.ident:
            return
        sign, dh = P.new_sign_key(), P.new_dh_key()
        self.ident = {
            "sign_priv": P.b64u(P.raw_private(sign)),
            "dh_priv": P.b64u(P.raw_private(dh)),
            "token": P.b64u(os.urandom(P.TOKEN_LEN)),
            "pair_secret": None,
            "pair_expiry": 0,
            "phone": None,
        }
        self.store.save_identity(self.ident)
        self.audit.add("identity.created", {"fp": P.fingerprint(self._a_sign_pub())})

    def _sign_key(self):
        return P.load_sign_key(P.b64u_dec(self.ident["sign_priv"]))

    def _dh_key(self):
        return P.load_dh_key(P.b64u_dec(self.ident["dh_priv"]))

    def _a_sign_pub(self) -> bytes:
        return P.raw_public(self._sign_key())

    def _a_dh_pub(self) -> bytes:
        return P.raw_public(self._dh_key())

    def _derive(self) -> None:
        self._keys = None
        self._shared = None
        if not self.paired:
            return
        phone = self.ident["phone"]
        p_sign, p_dh = P.b64u_dec(phone["sign_pub"]), P.b64u_dec(phone["dh_pub"])
        shared = P.dh(self._dh_key(), p_dh)
        self._shared = shared
        self._keys = P.session_keys(shared, self._a_sign_pub(), self._a_dh_pub(), p_sign, p_dh)

    def connect(self) -> None:
        if self.relay is None:
            self.relay = Relay(self.cfg["relay_url"], self.cfg["relay_key"],
                               P.mailbox_token(P.b64u_dec(self.ident["token"])))

    def start_pairing(self) -> str:
        """Opens a ten-minute pairing window and returns the QR code contents."""
        self.ensure_identity()
        secret = os.urandom(P.SECRET_LEN)
        self.ident["pair_secret"] = P.b64u(secret)
        self.ident["pair_expiry"] = time.time() + PAIR_WINDOW_S
        self.store.save_identity(self.ident)
        self.audit.add("pair.opened", {})
        return P.make_pair_code(P.b64u_dec(self.ident["token"]),
                                self._a_sign_pub(), self._a_dh_pub(), secret)

    def forget_phone(self, why: str) -> None:
        if not self.ident:
            return
        self.ident["phone"] = None
        self.ident["pair_secret"] = None
        self.ident["pair_expiry"] = 0
        self.store.save_identity(self.ident)
        self._keys = None
        self._shared = None
        self._sessions.clear()
        self._cur_sid = None
        self.audit.add("link.revoked", {"why": why})

    def link_summary(self) -> dict:
        if not self.ident:
            return {"identity": False, "paired": False}
        out = {"identity": True, "paired": self.paired,
               "laptop_key": P.fingerprint(self._a_sign_pub())}
        if self.paired:
            phone = self.ident["phone"]
            p_sign, p_dh = P.b64u_dec(phone["sign_pub"]), P.b64u_dec(phone["dh_pub"])
            out.update(phone_key=P.fingerprint(p_sign), phone_name=phone.get("name", ""),
                       sas=P.sas(self._a_sign_pub(), self._a_dh_pub(), p_sign, p_dh))
        return out

    # ------------------------------------------------------------ sending

    def _seal_out(self, obj: dict, sid):
        if sid is None:
            return P.seal(self._keys[1], obj)
        sess = self._sessions.get(sid)
        if sess is None:
            # The session ended while this answer was being prepared. Session
            # traffic must never fall back to the long-term keys: that would
            # quietly undo forward secrecy for shell output and file contents.
            return None
        return P.seal_session(sess["a2p"], sid, obj)

    def _post(self, obj: dict, sid=None) -> bool:
        if not self._keys:
            return False
        body = self._seal_out(obj, sid)
        if body is not None and len(body) > MAX_BODY:
            body = self._seal_out({"re": obj.get("re"), "ok": False, "ts": P.now_ms(),
                                   "data": {"error": "answer too large to send"}}, sid)
        if body is None:
            if time.time() - self._last_gone > 2:
                self._last_gone = time.time()
                self._event({"ev": "session.gone", "sid": P.b64u(sid)})
            return False
        try:
            with self._post_lock:
                self.relay.post(1, body)
            return True
        except RelayError as exc:
            self._log("could not post:", exc)
            return False

    def _reply(self, cmd_id: str, ok: bool, data: dict, sid=None) -> None:
        self._post({"re": cmd_id, "ok": ok, "data": data, "ts": P.now_ms()}, sid)

    def _event(self, obj: dict, sid=None) -> None:
        obj["ts"] = P.now_ms()
        self._post(obj, sid)

    def _wake_status(self) -> dict:
        return {"every_min": self._wake_every(), "armed": self.wake.supported,
                "hold_s": max(0, int(self._hold_until - time.time()))}

    def _push_vitals(self) -> None:
        self._last_push = time.time()
        sid = self._cur_sid
        if sid not in self._sessions:
            return   # telemetry only ever travels under a session key
        self._event({"ev": "vitals", "v": ops.vitals(), "audit": self.audit.head_info(),
                     "net": self.watch.status() if self.watch else {"state": "unknown"},
                     "wake": self._wake_status()}, sid)

    # ------------------------------------------------------------ receiving

    def _reject(self, why: str) -> None:
        now = time.time()
        self._rejects = [t for t in self._rejects if now - t < 60]
        if len(self._rejects) < 20:  # a flood cannot bloat the record
            self._rejects.append(now)
            self.audit.add("reject", {"why": why})
        self._log("rejected envelope:", why)

    def handle(self, body: str) -> None:
        try:
            kind = P.envelope_type(body)
        except P.ProtocolError as exc:
            return self._reject(str(exc))
        if kind == P.T_PAIR:
            self._handle_pair(body)
        elif kind == P.T_MSG:
            self._handle_msg(body)
        elif kind == P.T_SESS:
            self._handle_sess(body)
        else:
            self._reject("unknown envelope type")

    def _handle_pair(self, body: str) -> None:
        secret = self.ident.get("pair_secret")
        if not secret or time.time() > self.ident.get("pair_expiry", 0):
            return self._reject("pairing attempt while pairing is closed")
        try:
            p_dh = P.pair_envelope_dh_pub(body)
            shared = P.dh(self._dh_key(), p_dh)
            key = P.pair_key(shared, P.b64u_dec(secret), self._a_dh_pub(), p_dh)
            obj = P.open_pair(key, body)
            p_sign = P.b64u_dec(obj["sign_pub"])
            if len(p_sign) != P.PUB_LEN:
                raise P.ProtocolError("bad phone key")
        except (P.ProtocolError, KeyError, TypeError) as exc:
            return self._reject("pairing: " + str(exc))

        self.ident["phone"] = {
            "sign_pub": P.b64u(p_sign), "dh_pub": P.b64u(p_dh),
            "name": str(obj.get("name", ""))[:60], "paired_at": P.now_ms(),
        }
        self.ident["pair_secret"] = None  # one use only
        self.ident["pair_expiry"] = 0
        self.store.save_identity(self.ident)
        self.state["last_ctr"] = 0
        self.store.save_state(self.state)
        self._derive()
        code = P.sas(self._a_sign_pub(), self._a_dh_pub(), p_sign, p_dh)
        self.audit.add("pair.accepted", {"phone_fp": P.fingerprint(p_sign),
                                         "name": self.ident["phone"]["name"]})
        self._event({"ev": "paired", "host": socket.gethostname(), "sas": code})
        if self.on_paired:
            self.on_paired(code)

    def _handle_msg(self, body: str) -> None:
        """An envelope under the long-term keys."""
        if not self._keys:
            return self._reject("message while no phone is linked")
        try:
            inner = P.open_sealed(self._keys[0], body)
            cmd = P.verify_command(P.b64u_dec(self.ident["phone"]["sign_pub"]), inner)
        except P.ProtocolError as exc:
            return self._reject(str(exc))
        self._accept(cmd, None)

    def _handle_sess(self, body: str) -> None:
        """An envelope under a session's ephemeral keys."""
        if not self._keys:
            return self._reject("message while no phone is linked")
        try:
            sid = P.session_id_of(body)
        except P.ProtocolError as exc:
            return self._reject(str(exc))
        sess = self._sessions.get(sid)
        if sess and time.time() - sess["t"] > SESSION_IDLE_S:
            del self._sessions[sid]
            sess = None
        if sess is None:
            # Unknown session, usually because the agent restarted. Its keys are
            # gone for good, so tell the phone to start a new one.
            if time.time() - self._last_gone > 2:
                self._last_gone = time.time()
                self._event({"ev": "session.gone", "sid": P.b64u(sid)})
            return
        try:
            inner = P.open_session(sess["p2a"], body)
            cmd = P.verify_command(P.b64u_dec(self.ident["phone"]["sign_pub"]), inner)
        except P.ProtocolError as exc:
            return self._reject(str(exc))
        sess["t"] = time.time()
        self._accept(cmd, sid)

    def _accept(self, cmd: dict, sid) -> None:
        try:
            P.check_fresh(cmd, self.state["last_ctr"])
        except P.ProtocolError as exc:
            why = str(exc)
            self.audit.add("cmd.refused", {"id": cmd["id"], "op": cmd["op"], "why": why})
            if why != "replayed command":
                # Authentic but stale: burn its counter and tell the phone.
                self.state["last_ctr"] = cmd["ctr"]
                self.store.save_state(self.state)
                self._reply(cmd["id"], False, {"error": why}, sid)
            return

        self.state["last_ctr"] = cmd["ctr"]
        self.store.save_state(self.state)
        self._last_cmd = time.time()
        op, args = cmd["op"], cmd.get("args") or {}

        if sid is None and op not in STATIC_OPS:
            self.audit.add("cmd.refused", {"id": cmd["id"], "op": op, "why": "needs a session"})
            return self._reply(cmd["id"], False, {"error": "needs a session", "code": "need_session"})

        chunk = op in ("file.read", "file.write")
        if op.startswith("screen."):
            # One record entry per viewing, never per frame or keystroke:
            # typed text may be a password.
            if time.time() - self._last_screen > 120:
                self.audit.add("screen.view", {"id": cmd["id"]})
            self._last_screen = time.time()
        elif op == "clip.set":
            self.audit.add("cmd", {"id": cmd["id"], "op": op,
                                   "args": {"chars": len(str(args.get("text", "")))}})
        elif not (chunk and args.get("offset")):   # one record entry per file, not per piece
            self.audit.add("cmd", {"id": cmd["id"], "op": op,
                                   "args": {k: v for k, v in args.items() if k != "data"}})

        if op == "shell.exec" or op.split(".")[0] in ("file", "clip", "screen", "alert"):
            self._pool.submit(self._run_slow, cmd["id"], op, args, sid)
            return
        handler = self._ops.get(op)
        if handler is None:
            return self._reply(cmd["id"], False, {"error": "unknown operation"}, sid)
        try:
            ok, data = handler(args)
        except Exception as exc:  # an operation must never take the agent down
            ok, data = False, {"error": f"{type(exc).__name__}: {exc}"}
        self._reply(cmd["id"], ok, data, sid)
        if op == "link.revoke" and ok:
            self.forget_phone("revoked from phone")

    # ------------------------------------------------------------ operations

    def _op_ping(self, args):
        return True, {"pong": P.now_ms(), "version": VERSION}

    def _op_info(self, args):
        return True, {"v": ops.vitals(), "audit": self.audit.head_info(),
                      "net": self.watch.status() if self.watch else {"state": "unknown"},
                      "wake": self._wake_status()}

    def _op_wake(self, args):
        """Keep the laptop up and bring its screen on. Sent while the laptop is
        asleep, this is picked up at the next timer check-in."""
        try:
            minutes = max(1, min(240, int(args.get("minutes", self.cfg.get("wake_hold_minutes", 30)))))
        except (TypeError, ValueError):
            minutes = 30
        self._hold_until = time.time() + minutes * 60
        ops.nudge_display()
        return True, {"hold_min": minutes}

    @staticmethod
    def _result(ok: bool, message: str):
        return ok, ({"simulated": True} if message == "simulated" else
                    ({} if ok else {"error": message or "failed"}))

    def _op_lock(self, args):
        return self._result(*ops.lock())

    def _deferred(self, name: str, action) -> None:
        """Sleep and hibernate cut the network, so answer first, then act."""
        def go():
            ok, message = action()
            self.audit.add("power." + name, {"ok": ok, "note": message})
            if not ok:
                self._event({"ev": "notice", "level": "error",
                             "text": f"Laptop could not {name}: {message or 'Windows refused'}"})
        threading.Timer(1.5, go).start()

    def _op_sleep(self, args):
        self._hold_until = 0.0
        self._deferred("sleep", ops.sleep)
        return True, {"accepted": True}

    def _op_hibernate(self, args):
        self._hold_until = 0.0
        self._deferred("hibernate", ops.hibernate)
        return True, {"accepted": True}

    @staticmethod
    def _delay(args) -> int:
        try:
            return max(0, min(600, int(args.get("delay", 30))))
        except (TypeError, ValueError):
            return 30

    def _op_shutdown(self, args):
        delay = self._delay(args)
        ok, message = ops.shutdown(delay)
        ok, data = self._result(ok, message)
        data["delay"] = delay
        return ok, data

    def _op_restart(self, args):
        delay = self._delay(args)
        ok, message = ops.restart(delay)
        ok, data = self._result(ok, message)
        data["delay"] = delay
        return ok, data

    def _op_abort(self, args):
        return self._result(*ops.abort_shutdown())

    def _op_display_off(self, args):
        return self._result(*ops.display_off())

    def _op_kill(self, args):
        pid = args.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 4:
            return False, {"error": "bad process id"}
        ok, detail = ops.kill(pid)
        return ok, ({"name": detail} if ok else {"error": detail})

    def _op_net(self, args):
        return True, self.watch.status() if self.watch else {"state": "unknown"}

    def _op_audit(self, args):
        try:
            count = int(args.get("n", 40))
        except (TypeError, ValueError):
            count = 40
        return True, self.audit.tail(count)

    def _op_desktop(self, args):
        info = ops.rustdesk_info()
        if not info.get("installed"):
            return False, {"error": "RustDesk is not installed on the laptop."}
        if not info.get("id"):
            return False, {"error": "RustDesk did not report its ID. Open it once on the laptop."}
        return True, info

    def _op_session(self, args):
        """Phone sends a fresh public key; the agent answers with its own. Both
        private halves are discarded once the session keys are derived."""
        try:
            e_pub = P.b64u_dec(args["epub"])
            if len(e_pub) != P.PUB_LEN:
                raise ValueError
        except Exception:
            return False, {"error": "bad session request"}
        phone = self.ident["phone"]
        f = P.new_dh_key()
        f_pub = P.raw_public(f)
        sid = os.urandom(P.SID_LEN)
        p2a, a2p = P.session_ephemeral_keys(
            P.dh(f, e_pub), self._shared, self._a_sign_pub(), self._a_dh_pub(),
            P.b64u_dec(phone["sign_pub"]), P.b64u_dec(phone["dh_pub"]), e_pub, f_pub, sid)
        del f
        self._sessions[sid] = {"p2a": p2a, "a2p": a2p, "t": time.time()}
        while len(self._sessions) > 3:
            del self._sessions[min(self._sessions, key=lambda k: self._sessions[k]["t"])]
        self._cur_sid = sid
        return True, {"fpub": P.b64u(f_pub), "sid": P.b64u(sid)}

    def _op_revoke(self, args):
        return True, {"revoked": True}

    def _run_slow(self, cmd_id: str, op: str, args: dict, sid) -> None:
        """Shell and file work, off the main loop so the pulse keeps beating."""
        try:
            if op == "shell.exec":
                ok, data = self._shell(args)
            elif op == "file.list":
                ok, data = True, self.files.list(str(args.get("path") or ""))
            elif op == "file.read":
                ok, data = True, self.files.read(str(args["path"]), int(args.get("offset") or 0))
            elif op == "file.write":
                ok, data = True, self.files.write(
                    str(args["name"]), int(args.get("offset") or 0), str(args.get("data") or ""),
                    bool(args.get("final")), str(args.get("sha256") or ""))
            elif op == "clip.get":
                ok, data = True, {"text": ops.clip_get()}
            elif op == "clip.set":
                text = args.get("text")
                if not isinstance(text, str) or not text or len(text) > ops.CLIP_MAX:
                    ok, data = False, {"error": "bad clipboard text"}
                else:
                    ops.clip_set(text)
                    ok, data = True, {"chars": len(text)}
            elif op == "alert.test":
                if not self.alerts:
                    ok, data = False, {"error": "alerts are not running on the laptop"}
                else:
                    ok, data = True, {"id": self.alerts.raise_alert("test", "Test alert from your phone.", photo=True)}
            elif op == "alert.photo":
                if not self.alerts:
                    ok, data = False, {"error": "alerts are not running on the laptop"}
                else:
                    ok, data = True, self.alerts.photo(args.get("id"))
            elif op in ("screen.frame", "screen.input"):
                if not self.cfg.get("screen_enabled", True):
                    ok, data = False, {"error": "screen view is switched off on the laptop"}
                elif op == "screen.frame":
                    ok, data = True, ops.screen_frame(int(args.get("width") or 1024))
                else:
                    ops.screen_input(args)
                    ok, data = True, {}
            else:
                ok, data = False, {"error": "unknown operation"}
        except ops.ScreenLocked:
            ok, data = False, {"error": "The laptop is at the lock screen.", "code": "locked"}
        except (PermissionError, ValueError, KeyError, OSError) as exc:
            ok, data = False, {"error": str(exc) or type(exc).__name__}
        except Exception as exc:
            ok, data = False, {"error": f"{type(exc).__name__}: {exc}"}
        self._reply(cmd_id, ok, data, sid)

    def _shell(self, args: dict):
        if not self.cfg.get("shell_enabled", True):
            return False, {"error": "shell is switched off on the laptop"}
        command = args.get("cmd")
        if not isinstance(command, str) or not command.strip() or len(command) > 4000:
            return False, {"error": "bad command"}
        try:
            timeout = max(1, min(300, int(args.get("timeout", self.cfg.get("shell_timeout", 30)))))
        except (TypeError, ValueError):
            timeout = 30
        return True, self.shell.run(command, timeout)

    # ------------------------------------------------------------ main loop

    def _wake_every(self) -> int:
        try:
            return max(0, int(self.cfg.get("wake_checkin_minutes", 15)))
        except (TypeError, ValueError):
            return 0

    def _tick(self) -> bool:
        """Runs once per loop on the main thread. Keeps the wake timer armed,
        notices when the machine has just resumed, and tells Windows whether
        to stay up. Returns True right after a resume."""
        now = time.time()
        gap = now - self._last_tick
        self._last_tick = now
        resumed = gap > 90   # the loop never pauses this long while the machine is running
        if resumed:
            self.audit.add("wake", {"after_s": int(gap)})
            self._checkin_until = now + 75   # time for Wi-Fi, the portal login and one poll
            if self.watch:
                self.watch.kick()
        every = self._wake_every()
        if every and now > self.wake.due - 60:
            armed = self.wake.arm(every * 60)
            if armed != self._wake_armed:
                self._wake_armed = armed
                self.audit.add("wake.timer", {"armed": armed, "every_min": every})
        hold = now < self._hold_until
        flags = (hold or now < self._checkin_until, hold)
        if flags != self._awake_flags:
            self._awake_flags = flags
            ops.keep_awake(*flags)
        return resumed

    def pause(self) -> None:
        self.paused.set()
        self.audit.add("agent.pause", {})

    def resume(self) -> None:
        self.paused.clear()
        self.audit.add("agent.resume", {})

    def stop(self) -> None:
        self._stop.set()
        if self.tray:
            self.tray.stop()
        if self.watch:
            self.watch.stop()
        if self.alerts:
            self.alerts.stop()

    def run(self) -> None:
        self.connect()
        self.audit.add("agent.start", {"version": VERSION, "host": socket.gethostname()})
        if self.cfg.get("watchdog", True):
            self.watch = NetWatch(self.cfg, self.audit)
            self.watch.start()
        if self.cfg.get("alerts_enabled", True):
            self.alerts = Alerts(self)
            self.alerts.start()
        if self.paired:
            self._event({"ev": "online", "host": socket.gethostname()})

        failures = 0
        while not self._stop.is_set():
            if self._tick():
                failures = 0   # just resumed: retry the relay straight away
            if self.paused.is_set():
                # Paused from the tray: commands stay on the relay until resumed.
                self._stop.wait(1.0)
                continue
            try:
                res = self.relay.fetch(0, self.state["after"])
            except RelayError as exc:
                failures += 1
                if failures == 1:
                    self._log("relay:", exc)
                if self.watch:
                    self.watch.kick()
                self._stop.wait(min(30.0, 2.0 ** min(failures, 5)))
                continue
            if failures:
                self._log("relay reachable again")
            failures = 0

            for env in res["env"]:
                self.handle(env["body"])
                self.state["after"] = env["id"]
                self.store.save_state(self.state)

            peer = res.get("peer_age_ms")
            phone_watching = peer is not None and peer < 12_000
            if self.paired and phone_watching and time.time() - self._last_push >= 3.0:
                self._push_vitals()
            busy = phone_watching or time.time() - self._last_cmd < 30
            viewing = time.time() - self._last_screen < 5
            self._stop.wait(0.25 if viewing else 0.8 if busy else 4.0)

        self.audit.add("agent.stop", {})
