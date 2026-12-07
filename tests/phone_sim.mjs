// Plays the phone against the real Python agent, using the real app/proto.js.
import * as P from '../app/proto.js';
import readline from 'node:readline';

const rl = readline.createInterface({ input: process.stdin });
const waiting = [];
rl.on('line', (line) => { const w = waiting.shift(); if (w) w(JSON.parse(line)); });
const ask = (msg) => new Promise((res) => { waiting.push(res); process.stdout.write(JSON.stringify(msg) + '\n'); });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const results = [];
const check = (name, pass, note = '') => { results.push({ name, pass: Boolean(pass), note }); };

const code = P.parsePairCode(process.argv[2]);
const SHARE = process.argv[3];
const keys = await P.generatePhoneKeys(false);
let after = 0;
let ctr = 0;
let ks = null;      // long-term direction keys
let sess = null;    // current forward-secret session
const inbox = [];

async function poll() {
  const res = await ask({ op: 'fetch', after });
  for (const env of res.env) {
    after = env.id;
    try {
      const kind = P.envelopeKind(env.body);
      if (kind.type === 3) {
        const msg = sess && kind.sid === sess.sidText ? await P.openSession(sess.a2p, env.body) : { foreignSession: true };
        inbox.push({ ...msg, viaSession: true });
      } else inbox.push(await P.open(ks.a2p, env.body));
    } catch { inbox.push({ undecryptable: true }); }
  }
}
async function waitFor(pred, ms = 8000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    await poll();
    const i = inbox.findIndex(pred);
    if (i !== -1) return inbox.splice(i, 1)[0];
    await sleep(150);
  }
  return null;
}
// opts.plain: seal under the long-term keys even if a session is open.
async function buildCommand(op, args = {}, { ttl = 60000, signKey = keys.sign.privateKey, plain = false, via = sess } = {}) {
  ctr = Math.max(ctr + 1, Date.now());
  const now = Date.now();
  const cmd = { id: crypto.randomUUID(), ctr, ts: now, exp: now + ttl, op, args };
  const signed = await P.signCommand(signKey, cmd);
  const body = via && !plain ? await P.sealSession(via.p2a, via.sid, signed) : await P.seal(ks.p2a, signed);
  return { cmd, body };
}
async function run(op, args, opts) {
  const { cmd, body } = await buildCommand(op, args, opts);
  await ask({ op: 'post', body });
  return { cmd, body, reply: await waitFor((m) => m.re === cmd.id, opts?.wait ?? 8000) };
}
async function openSession() {
  const eph = await P.generateEphemeral();
  const { reply } = await run('session.open', { epub: P.b64u(eph.pub) }, { plain: true });
  if (!reply?.ok) return null;
  const sid = P.b64uDec(reply.data.sid);
  const k = await P.ephemeralSessionKeys(eph.key, P.b64uDec(reply.data.fpub), keys.dh.privateKey,
    code.aSign, code.aDh, keys.signPub, keys.dhPub, eph.pub, sid);
  return { sid, sidText: reply.data.sid, ...k };
}

// 1. A pairing attempt with the wrong one-time secret must be ignored.
{
  const bad = code.secret.slice(); bad[0] ^= 1;
  const k = await P.pairKey(keys.dh.privateKey, bad, code.aDh, keys.dhPub);
  await ask({ op: 'post', body: await P.sealPair(k, keys.dhPub, { sign_pub: P.b64u(keys.signPub), name: 'intruder' }) });
}
// 2. Real pairing.
{
  const k = await P.pairKey(keys.dh.privateKey, code.secret, code.aDh, keys.dhPub);
  await ask({ op: 'post', body: await P.sealPair(k, keys.dhPub, { sign_pub: P.b64u(keys.signPub), name: 'test phone' }) });
  ks = await P.sessionKeys(keys.dh.privateKey, code.aSign, code.aDh, keys.signPub, keys.dhPub);
  const ev = await waitFor((m) => m.ev === 'paired');
  const mine = await P.sas(code.aSign, code.aDh, keys.signPub, keys.dhPub);
  check('pairing completes and both sides compute the same 6-digit code', ev && ev.sas === mine, ev ? `${ev.sas} vs ${mine}` : 'no paired event');
}
// 3. Before any session: what the long-term keys alone may and may not do.
{
  const lock = (await run('power.lock')).reply;
  check('power command works without a session (so it can be queued)', lock?.ok === true && !lock.viaSession);
  const sh = (await run('shell.exec', { cmd: 'echo nope' })).reply;
  check('shell without a session is refused', sh?.ok === false && sh.data.code === 'need_session');
  const cl = (await run('clip.get')).reply;
  check('clipboard without a session is refused', cl?.ok === false && cl.data.code === 'need_session');
  const fl = (await run('file.list', { path: '' })).reply;
  check('files without a session are refused', fl?.ok === false && fl.data.code === 'need_session');
}
// 4. Forward-secret session.
{
  sess = await openSession();
  const ping = sess && (await run('ping')).reply;
  check('session opens and its answers come back under the session key', ping?.ok === true && ping.viaSession === true);
  const second = await openSession();
  const cross = await P.sealSession(sess.p2a, second.sid, { x: 1 });
  let opened = true;
  try { await P.openSession(second.p2a, cross); } catch { opened = false; }
  check('two sessions have unrelated keys', second && second.sidText !== sess.sidText && !opened);
  const info = (await run('sys.info')).reply;
  check('telemetry comes back inside the session', info?.ok && info.viaSession && typeof info.data.v.host === 'string' && info.data.audit.n > 0);
  const sh = (await run('shell.exec', { cmd: 'echo hello-$((6*7))' })).reply;
  check('shell command runs and returns output', sh?.ok && sh.data.out.includes('hello-42'), sh?.data?.out);
  await run('shell.exec', { cmd: 'cd /tmp' });
  const pwd = (await run('shell.exec', { cmd: 'pwd' })).reply;
  check('shell remembers its working directory', pwd?.ok && pwd.data.out.trim() === '/tmp', pwd?.data?.out);
  const wake = (await run('power.wake')).reply;
  check('power.wake is accepted and reports the hold time', wake?.ok === true && wake.data.hold_min === 30);
  const nope = (await run('format.disk')).reply;
  check('operation outside the allow-list is refused', nope?.ok === false && /unknown/.test(nope.data.error));

  const ghost = { ...sess, sid: crypto.getRandomValues(new Uint8Array(8)) };
  const lost = await buildCommand('ping', {}, { via: ghost });
  await ask({ op: 'post', body: lost.body });
  const gone = await waitFor((m) => m.ev === 'session.gone', 3000);
  check('an unknown session is answered with "start a new one", not silence', gone && gone.sid === P.b64u(ghost.sid) && !gone.viaSession);
}
// 5. Files.
{
  const roots = (await run('file.list', { path: '' })).reply;
  check('shared folders are listed', roots?.ok && roots.data.entries.length === 1 && roots.data.entries[0].path === SHARE);
  const data = crypto.getRandomValues(new Uint8Array(60000));
  const big = new Uint8Array(130000); big.set(data); big.set(data, 60000); big.set(data.subarray(0, 10000), 120000);
  const sha256 = P.hex(new Uint8Array(await crypto.subtle.digest('SHA-256', big)));
  let offset = 0; let res;
  do {
    const end = Math.min(big.length, offset + 48 * 1024);
    res = (await run('file.write', { name: '../../escape/rv test.bin', offset, data: P.b64u(big.subarray(offset, end)), final: end >= big.length, sha256 })).reply;
    offset = end;
  } while (res?.ok && offset < big.length);
  const saved = res?.data?.saved || '';
  check('a 130 KB upload lands in the inbox under a bare name', res?.ok && saved.startsWith(SHARE) && saved.endsWith('rv test.bin') && !saved.includes('escape'), saved);

  const parts = []; let at = 0; let want = null; let r;
  do {
    r = (await run('file.read', { path: saved, offset: at })).reply;
    if (!r?.ok) break;
    const chunk = P.b64uDec(r.data.data); parts.push(chunk); at += chunk.length; want = r.data.sha256 || want;
  } while (!r.data.eof);
  const back = new Uint8Array(at); let o = 0; for (const c of parts) { back.set(c, o); o += c.length; }
  const got = P.hex(new Uint8Array(await crypto.subtle.digest('SHA-256', back)));
  check('the download is byte-identical and matches the laptop checksum', r?.ok && at === big.length && got === sha256 && want === sha256, `${at} bytes in ${parts.length} pieces`);

  const out = (await run('file.read', { path: '/etc/passwd', offset: 0 })).reply;
  const dots = (await run('file.list', { path: SHARE + '/../..' })).reply;
  check('paths outside the shared folders are refused', out?.ok === false && dots?.ok === false && /outside/.test(out.data.error));
  const bad = (await run('file.write', { name: 'x.bin', offset: 0, data: P.b64u(big.subarray(0, 100)), final: true, sha256: '00' })).reply;
  check('an upload with the wrong checksum is discarded', bad?.ok === false && /damaged/.test(bad.data.error));
}
// 5b. Clipboard and screen view.
{
  const text = 'héllo from the phone ✓';
  const set = (await run('clip.set', { text })).reply;
  const get = (await run('clip.get')).reply;
  check('clipboard round trip through the session', set?.ok && get?.ok && get.data.text === text);
  const scr = (await run('screen.frame', { width: 800 })).reply;
  const inp = (await run('screen.input', { kind: 'text', text: 'secret-typed' })).reply;
  check('screen view answers with a clear error where it cannot capture', scr?.ok === false && inp?.ok === false && scr.viaSession);
}
// 5c. Alerts.
{
  const t = (await run('alert.test')).reply;
  const ev = await waitFor((m) => m.ev === 'alert', 4000);
  check('a test alert reaches the phone under the long-term keys (no session needed)',
    t?.ok && ev && ev.id === t.data.id && ev.kind === 'test' && !ev.viaSession);
  const bad = (await run('alert.photo', { id: '../../etc' })).reply;
  const none = (await run('alert.photo', { id: t?.data?.id })).reply;
  check('alert photos are fetched only by a valid id, inside a session', bad?.ok === false && none?.ok === false && none.viaSession);
  const pa = (await run('alert.photo', { id: t?.data?.id }, { plain: true })).reply;
  check('alert photos cannot be fetched without a session', pa?.ok === false && pa.data.code === 'need_session');
}
// 6. Attacks.
{
  const first = await run('ping');
  await ask({ op: 'post', body: first.body });               // replay the exact envelope
  const again = await waitFor((m) => m.re === first.cmd.id, 2500);
  check('replayed envelope gets no second answer', first.reply?.ok && again === null);

  const stale = await run('ping', {}, { ttl: -5000 });
  check('expired command is refused', stale.reply?.ok === false && /expired/.test(stale.reply.data.error));

  const t = await buildCommand('ping');
  const raw = P.b64uDec(t.body); raw[raw.length - 3] ^= 0x40;
  await ask({ op: 'post', body: P.b64u(raw) });
  check('tampered envelope is dropped', (await waitFor((m) => m.re === t.cmd.id, 2500)) === null);

  const mallory = await P.generatePhoneKeys(false);
  const forged = await run('power.shutdown', { delay: 0 }, { signKey: mallory.sign.privateKey, wait: 2500 });
  check('command signed by the wrong key is dropped', forged.reply === null);

  await ask({ op: 'post', body: 'AAAA-not-an-envelope' });
}
// 7. Audit record.
{
  const rec = (await run('audit.tail', { n: 200 })).reply;
  const chain = await P.verifyChain(rec.data.entries);
  check('audit chain verifies on the phone', rec.ok && rec.data.intact && chain.every((e) => e.good), `${chain.length} entries`);
  const rejects = chain.filter((e) => e.kind === 'reject').length;
  const refused = chain.filter((e) => e.kind === 'cmd.refused').length;
  check('every attack left a record entry', rejects >= 4 && refused >= 4, `${rejects} rejects, ${refused} refused`);
  const fileCmds = chain.filter((e) => e.kind === 'cmd' && e.data.op === 'file.write');
  check('file pieces are recorded once per file and never include contents', fileCmds.length === 2 && fileCmds.every((e) => !('data' in e.data.args)));
  check('the alert is in the record', chain.some((e) => e.kind === 'alert' && e.data.kind === 'test'));
  const raw = JSON.stringify(rec.data.entries);
  check('clipboard text and typed screen input never reach the record',
    !raw.includes('héllo') && !raw.includes('secret-typed') && chain.some((e) => e.kind === 'screen.view'));
  const edited = rec.data.entries.map((e) => ({ ...e }));
  edited[2].b = edited[2].b.replace('agent.start', 'agent.stop');
  check('editing one entry breaks the chain from there on', (await P.verifyChain(edited)).slice(2).every((e) => !e.good));
}
// 8. Revocation.
{
  const rv = (await run('link.revoke')).reply;
  const after = await run('ping', {}, { wait: 2500, plain: true });
  check('after revoke the phone is locked out', rv?.ok === true && after.reply === null);
}

await ask({ op: 'done', results });
process.exit(results.every((r) => r.pass) ? 0 : 1);
