"""End-to-end test: the real agent loop against a phone driven by app/proto.js."""
import json, os, subprocess, sys, tempfile, threading

home = tempfile.mkdtemp(prefix="rv-test-")
os.environ["REVENANT_HOME"] = home
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))

from revenant.agent import Agent
from revenant.audit import AuditLog
from revenant.relay import MemoryRelay
from revenant.store import Store
from revenant import protocol as P

store = Store()
share = os.path.realpath(tempfile.mkdtemp(prefix="rv-share-"))
cfg = store.config(); cfg["watchdog"] = False
cfg["file_roots"] = [share]; cfg["file_inbox"] = os.path.join(share, "inbox")
store.save_config(cfg)
relay = MemoryRelay()
agent = Agent(store, relay=relay)
code = agent.start_pairing()
paired = []
agent.on_paired = paired.append
t = threading.Thread(target=agent.run, daemon=True); t.start()

node = subprocess.Popen(["node", os.path.join(os.path.dirname(__file__), "phone_sim.mjs"), code, share],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
results = None
for line in node.stdout:
    msg = json.loads(line)
    if msg["op"] == "post":
        out = {"id": relay.post(0, msg["body"])}
    elif msg["op"] == "fetch":
        out = relay.fetch(1, msg["after"])
    else:
        results = msg["results"]; out = {}
    node.stdin.write(json.dumps(out) + "\n"); node.stdin.flush()
node.wait()
agent.stop(); t.join(timeout=6)

checks = list(results or [])
def check(name, ok, note=""): checks.append({"name": name, "pass": bool(ok), "note": note})

check("agent printed a pairing code for the user", len(paired) == 1 and len(paired[0]) == 6)
check("pairing secret is single use", agent.ident["pair_secret"] is None)
ok, n, bad = AuditLog(store.path("audit.log")).verify()
check("record verifies from disk", ok, f"{n} entries")
lines = open(store.path("audit.log"), encoding="utf-8").read().splitlines()
del lines[3]
open(store.path("audit.log"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
ok2, _, bad2 = AuditLog(store.path("audit.log")).verify()
check("deleting a record line is detected", not ok2 and bad2 == 3)
blob = open(store.path("identity.bin"), "rb").read()
check("identity file round-trips", json.loads(__import__("revenant.store").store.unprotect(blob))["token"] == agent.ident["token"])

# Python phone side must agree with the JS phone side (same derivations).
a_s, a_d, p_s, p_d = (P.new_sign_key(), P.new_dh_key(), P.new_sign_key(), P.new_dh_key())
pub = P.raw_public
k1 = P.session_keys(P.dh(a_d, pub(p_d)), pub(a_s), pub(a_d), pub(p_s), pub(p_d))
k2 = P.session_keys(P.dh(p_d, pub(a_d)), pub(a_s), pub(a_d), pub(p_s), pub(p_d))
check("both ends derive identical direction keys", k1 == k2 and k1[0] != k1[1])
import os as _os
e1, f1, e2, f2 = (P.new_dh_key() for _ in range(4))
st = P.dh(a_d, pub(p_d)); ids = (pub(a_s), pub(a_d), pub(p_s), pub(p_d)); sid = _os.urandom(8)
sA = P.session_ephemeral_keys(P.dh(f1, pub(e1)), st, *ids, pub(e1), pub(f1), sid)
sP = P.session_ephemeral_keys(P.dh(e1, pub(f1)), st, *ids, pub(e1), pub(f1), sid)
sB = P.session_ephemeral_keys(P.dh(f2, pub(e2)), st, *ids, pub(e2), pub(f2), sid)
check("session keys agree on both ends and differ per session", sA == sP and sA != sB and sA != k1)
check("session keys are never written to disk",
      not any(k.hex() in open(store.path(n), "rb").read().hex() for n in ("state.json",) for k in sA)
      and "sessions" not in json.loads(__import__("revenant.store").store.unprotect(open(store.path("identity.bin"), "rb").read())))
try:
    P.open_sealed(k1[1], P.seal(k1[0], {"x": 1})); reflected = True
except P.ProtocolError:
    reflected = False
check("an envelope cannot be opened with the other direction's key", not reflected)

agent._keys = (b"0" * 32, b"1" * 32)
check("session traffic is never re-sent under the long-term keys",
      agent._seal_out({"x": 1}, b"gone-sid") is None and agent._seal_out({"x": 1}, None) is not None)
agent._keys = None
now = P.now_ms()
try:
    P.check_fresh({"ctr": 9, "ts": now, "exp": now + 30 * 3600 * 1000}, 1); long_ok = True
except P.ProtocolError:
    long_ok = False
check("a command with an over-long lifetime is refused", not long_ok)
try:
    agent.files.write("NUL.txt", 0, "", True, ""); reserved_ok = True
except ValueError:
    reserved_ok = False
check("Windows device names are refused as upload names", not reserved_ok)

width = max(len(c["name"]) for c in checks)
for c in checks:
    print(("PASS  " if c["pass"] else "FAIL  ") + c["name"].ljust(width) + ("   " + str(c["note"]) if c["note"] else ""))
failed = [c for c in checks if not c["pass"]]
print(f"\n{len(checks) - len(failed)} of {len(checks)} checks passed")
sys.exit(1 if failed or node.returncode else 0)
