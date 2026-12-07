import * as P from './proto.js';

const RELAY = 'https://lizohvyhwrrasagxsgom.supabase.co';
const RELAY_KEY = 'sb_publishable_3sspLOuFb1XKz5IyYlEmLA_e36sMLzS';
const ALIVE_MS = 12000;      // a pulse newer than this means the laptop is up
const QUEUE_TTL = 12 * 3600 * 1000;
const HOLD_MS = 800;
const SESSION_MAX_MS = 30 * 60 * 1000;   // re-key at least this often
// Commands allowed under the long-term keys alone: the ones that must work
// while the laptop is asleep and cannot take part in a handshake.
const STATIC_OPS = new Set(['session.open', 'ping', 'link.revoke', 'power.wake', 'power.lock', 'power.sleep',
  'power.hibernate', 'power.shutdown', 'power.restart', 'power.abort', 'power.display_off']);

const $ = (id) => document.getElementById(id);
const DEMO = new URLSearchParams(location.search).has('demo');

// ------------------------------------------------------------------ storage

const idb = {
  _db: null,
  db() {
    if (!this._db) {
      this._db = new Promise((resolve, reject) => {
        const req = indexedDB.open('revenant', 1);
        req.onupgradeneeded = () => req.result.createObjectStore('kv');
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    return this._db;
  },
  async tx(mode, fn) {
    const db = await this.db();
    return new Promise((resolve, reject) => {
      const t = db.transaction('kv', mode);
      const req = fn(t.objectStore('kv'));
      t.oncomplete = () => resolve(req.result);
      t.onerror = () => reject(t.error);
    });
  },
  get(k) { return this.tx('readonly', (s) => s.get(k)); },
  set(k, v) { return this.tx('readwrite', (s) => s.put(v, k)); },
  del(k) { return this.tx('readwrite', (s) => s.delete(k)); },
};

// ------------------------------------------------------------------ relay

async function rpc(fn, payload) {
  const res = await fetch(`${RELAY}/rest/v1/rpc/${fn}`, {
    method: 'POST',
    headers: { apikey: RELAY_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    cache: 'no-store',
  });
  if (!res.ok) {
    const err = new Error(`relay answered ${res.status}`);
    err.status = res.status;
    throw err;
  }
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

// ------------------------------------------------------------------ link

class Emitter {
  constructor() { this.handlers = {}; }
  on(name, fn) { (this.handlers[name] ||= []).push(fn); }
  emit(name, data) { for (const fn of this.handlers[name] || []) fn(data); }
}

// A live, encrypted link to one laptop through the relay.
class Link extends Emitter {
  constructor(rec) {
    super();
    this.rec = rec;
    this.pending = new Map();
    this.labels = new Map();
    this.timer = null;
    this.busy = false;
    this.dirty = false;
    this.session = null;    // { sid, sidText, p2a, a2p, at }: memory only, never stored
    this.opening = null;
  }

  // Opens a forward-secret session: a fresh key exchange whose private half is
  // thrown away as soon as the session keys exist.
  ensureSession() {
    if (this.session && Date.now() - this.session.at < SESSION_MAX_MS) return Promise.resolve();
    if (this.opening) return this.opening;
    this.opening = (async () => {
      const r = this.rec;
      const eph = await P.generateEphemeral();
      const res = await this.send('session.open', { epub: P.b64u(eph.pub) }, { wait: 12000 }, null);
      if (!res.ok) throw new Error(res.data?.error || 'session refused');
      const sid = P.b64uDec(res.data.sid);
      const keys = await P.ephemeralSessionKeys(eph.key, P.b64uDec(res.data.fpub), r.dh.privateKey,
        r.aSign, r.aDh, r.signPub, r.dhPub, eph.pub, sid);
      this.session = { sid, sidText: res.data.sid, p2a: keys.p2a, a2p: keys.a2p, at: Date.now() };
    })().finally(() => { this.opening = null; });
    return this.opening;
  }

  async init() {
    const r = this.rec;
    this.keys = await P.sessionKeys(r.dh.privateKey, r.aSign, r.aDh, r.signPub, r.dhPub);
  }

  save() { return idb.set('link', this.rec); }

  // Signs, seals and posts one command. Resolves with the laptop's answer, or
  // rejects with code 'timeout' if none arrives within `wait` ms; the command
  // itself stays valid on the relay until `ttl` runs out.
  async command(op, args = {}, opts = {}) {
    for (let attempt = 0; ; attempt++) {
      if (!STATIC_OPS.has(op)) await this.ensureSession();
      try {
        return await this.send(op, args, opts, this.session);
      } catch (err) {
        // The laptop forgot the session (it restarted): open a new one, once.
        if (err.code === 'resession' && attempt === 0) continue;
        throw err;
      }
    }
  }

  async send(op, args, { ttl = 60000, wait = 15000, label = op } = {}, sess = null) {
    const now = Date.now();
    this.rec.ctr = Math.max(this.rec.ctr + 1, now);
    await this.save();
    const cmd = { id: crypto.randomUUID(), ctr: this.rec.ctr, ts: now, exp: now + ttl, op, args };
    const signed = await P.signCommand(this.rec.sign.privateKey, cmd);
    const body = sess ? await P.sealSession(sess.p2a, sess.sid, signed) : await P.seal(this.keys.p2a, signed);
    await rpc('rv_post', { p_token: this.rec.token, p_dir: 0, p_body: body });
    this.labels.set(cmd.id, label);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(cmd.id);
        reject(Object.assign(new Error('no answer yet'), { code: 'timeout' }));
      }, wait);
      this.pending.set(cmd.id, { resolve, reject, timer, sid: sess?.sidText });
    });
  }

  handle(obj) {
    if (typeof obj.re === 'string') {
      const waiter = this.pending.get(obj.re);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.pending.delete(obj.re);
        waiter.resolve(obj);
      } else if (this.labels.has(obj.re)) {
        this.emit('late', { label: this.labels.get(obj.re), ok: obj.ok, data: obj.data });
      }
      this.labels.delete(obj.re);
    } else if (obj.ev === 'session.gone') {
      if (this.session && obj.sid === this.session.sidText) this.session = null;
      for (const [id, waiter] of this.pending) {
        if (waiter.sid !== obj.sid) continue;
        clearTimeout(waiter.timer);
        this.pending.delete(id);
        waiter.reject(Object.assign(new Error('session ended'), { code: 'resession' }));
      }
    } else if (typeof obj.ev === 'string') {
      this.emit(obj.ev, obj);
    }
  }

  async openEnvelope(body) {
    const kind = P.envelopeKind(body);
    if (kind.type !== 3) return P.open(this.keys.a2p, body);
    if (this.session && kind.sid === this.session.sidText) return P.openSession(this.session.a2p, body);
    return null;   // left over from a session this app instance no longer holds
  }

  async poll() {
    if (this.busy) return;
    this.busy = true;
    try {
      const res = await rpc('rv_fetch', { p_token: this.rec.token, p_dir: 1, p_after: this.rec.after });
      for (const env of res.env) {
        this.rec.after = env.id;
        this.dirty = true;
        try {
          const obj = await this.openEnvelope(env.body);
          if (obj) this.handle(obj);
        } catch {
          this.emit('forgery', {});
        }
      }
      if (this.dirty) { this.dirty = false; await this.save(); }
      this.emit('presence', { age: res.peer_age_ms, pending: res.pending });
    } catch (err) {
      this.emit('relay-down', err);
    } finally {
      this.busy = false;
    }
  }

  start() {
    const tick = () => { if (document.visibilityState === 'visible') this.poll(); };
    tick();
    this.timer = setInterval(tick, 1000);
    document.addEventListener('visibilitychange', tick);
  }

  stop() { clearInterval(this.timer); }
}

// Stand-in laptop for the demo. Same interface as Link, no network, no keys.
class DemoLink extends Emitter {
  constructor() {
    super();
    this.rec = { host: 'laptop-demo', sas: '481 207', linkedAt: Date.now() - 86400000 * 3, anchor: null,
                 lastSeenAt: Date.now(), told: null, signFp: 'a41f09c2e77b3d10', laptopFp: '5c0e9a117f42d8b6' };
    this.up = true;
    this.locked = false;
    this.cwd = 'C:\\Users\\demo';
    this.log = [];
    this.t0 = Date.now();
  }
  async init() {
    for (const [kind, data] of [['identity.created', { fp: '5c0e9a117f42d8b6' }], ['pair.opened', {}],
      ['pair.accepted', { name: 'Android phone' }], ['agent.start', { version: '0.1.0' }],
      ['net', { from: 'captive', to: 'online' }], ['net.portal_login', { exit: 0 }],
      ['cmd', { op: 'power.lock', args: {} }], ['reject', { why: 'envelope failed authentication' }]]) {
      await this.record(kind, data);
    }
  }
  async record(kind, data) {
    const prev = this.log.length ? this.log[this.log.length - 1].h : P.GENESIS;
    const b = JSON.stringify([this.log.length + 1, Date.now() - (9 - this.log.length) * 400000, kind, data]);
    const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(prev + '\n' + b));
    this.log.push({ b, prev, h: P.hex(new Uint8Array(d)) });
  }
  save() { return Promise.resolve(); }
  ensureSession() { this.session = {}; return Promise.resolve(); }
  vitals() {
    const t = (Date.now() - this.t0) / 1000;
    return {
      host: 'laptop-demo', locked: this.locked, cpu: Math.round(14 + 9 * Math.sin(t / 4)),
      mem: { used: 9.3e9 + 3e8 * Math.sin(t / 9), total: 16.9e9 }, disk: { free: 212e9, total: 512e9 },
      battery: { pct: 84, plugged: true }, ssid: 'Hostel-5G', up_s: 11520 + Math.round(t),
      procs: [{ name: 'python.exe', cpu: 6.2, mem: 1.4e9 }, { name: 'Code.exe', cpu: 3.1, mem: 9.1e8 },
        { name: 'chrome.exe', cpu: 2.4, mem: 1.9e9 }, { name: 'ollama.exe', cpu: 0.8, mem: 4.2e9 },
        { name: 'explorer.exe', cpu: 0.2, mem: 1.6e8 }],
    };
  }
  async command(op, args = {}) {
    await new Promise((r) => setTimeout(r, 350));
    if (!this.up) throw Object.assign(new Error('no answer yet'), { code: 'timeout' });
    await this.record('cmd', { op, args });
    if (op === 'power.lock') { this.locked = true; setTimeout(() => { this.locked = false; }, 9000); return { ok: true, data: {} }; }
    if (['power.sleep', 'power.hibernate'].includes(op)) {
      setTimeout(() => { this.up = false; this.rec.lastSeenAt = Date.now(); }, 1500);
      setTimeout(() => { this.up = true; }, 14000);
      return { ok: true, data: { accepted: true } };
    }
    if (['power.shutdown', 'power.restart'].includes(op)) return { ok: true, data: { delay: 30 } };
    if (op === 'audit.tail') return { ok: true, data: { entries: this.log.slice(-60), total: this.log.length, intact: true } };
    if (op === 'file.list') {
      return { ok: true, data: args.path
        ? { path: args.path, parent: '', more: false, entries: [
          { name: 'project-review', dir: true, path: args.path + '\\project-review', size: 0 },
          { name: 'notes.txt', dir: false, path: args.path + '\\notes.txt', size: 38 }] }
        : { path: '', parent: '', more: false, entries: [{ name: 'Documents', dir: true, path: 'C:\\Users\\demo\\Documents' }] } };
    }
    if (op === 'file.read') {
      const text = new TextEncoder().encode('This file exists only in the demo.\n');
      const d = await crypto.subtle.digest('SHA-256', text);
      return { ok: true, data: { data: P.b64u(text), size: text.length, eof: true, sha256: P.hex(new Uint8Array(d)) } };
    }
    if (op === 'file.write') return { ok: true, data: args.final ? { saved: 'C:\\Users\\demo\\Downloads\\Revenant\\' + args.name } : { have: 0 } };
    if (op === 'shell.exec') {
      const out = args.cmd.trim() === 'whoami' ? 'laptop-demo\\demo'
        : 'This is the demo. A real laptop would run the command and send back its output.';
      return { ok: true, data: { out, code: 0, cwd: this.cwd, ms: 120 } };
    }
    return { ok: true, data: {} };
  }
  start() {
    const beat = () => {
      this.emit('presence', { age: this.up ? 700 : Date.now() - this.rec.lastSeenAt, pending: 0 });
    };
    const vit = () => {
      if (this.up) this.emit('vitals', { v: this.vitals(), ts: Date.now(), net: { state: 'online', logins: 3 },
        wake: { every_min: 15, armed: true, hold_s: 0 },
        audit: { n: this.log.length, h: this.log[this.log.length - 1].h } });
    };
    beat(); vit();
    setInterval(beat, 1000);
    setInterval(vit, 3000);
  }
  stop() {}
}

// ------------------------------------------------------------------ pulse trace

const BEAT = [0, 0.06, 0.11, 0.06, 0, 0, -0.1, 0.55, 1, 0.2, -0.38, -0.1, 0, 0, 0, 0.05, 0.12, 0.18, 0.2, 0.17, 0.1, 0.04, 0];

class Trace {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.queue = [];
    this.samples = [];
    this.still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.alive = false;
    this.running = false;
    this.resize();
    addEventListener('resize', () => this.resize());
  }
  resize() {
    const box = this.canvas.getBoundingClientRect();
    const dpr = Math.min(devicePixelRatio || 1, 3);
    this.w = Math.max(100, Math.round(box.width));
    this.h = Math.max(40, Math.round(box.height));
    this.canvas.width = this.w * dpr;
    this.canvas.height = this.h * dpr;
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const n = Math.ceil(this.w / 2) + 1;
    while (this.samples.length < n) this.samples.unshift(0);
    this.samples = this.samples.slice(-n);
    this.draw();
  }
  beat() { if (this.queue.length < BEAT.length) this.queue.push(...BEAT); }
  setAlive(alive) { this.alive = alive; if (this.still) this.draw(); }
  run(on) {
    if (this.still || on === this.running) return;
    this.running = on;
    const frame = () => {
      if (!this.running) return;
      this.samples.push(this.queue.length ? this.queue.shift() : 0);
      this.samples.shift();
      this.draw();
      requestAnimationFrame(frame);
    };
    if (on) requestAnimationFrame(frame);
  }
  draw() {
    const { ctx, w, h } = this;
    const css = getComputedStyle(document.documentElement);
    ctx.clearRect(0, 0, w, h);
    // chart-paper grid
    ctx.strokeStyle = 'rgba(190, 235, 211, 0.09)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let x = 0.5; x < w; x += 18) { ctx.moveTo(x, 0); ctx.lineTo(x, h); }
    for (let y = 0.5; y < h; y += 18) { ctx.moveTo(0, y); ctx.lineTo(w, y); }
    ctx.stroke();

    const base = h * 0.68;
    const amp = h * 0.56;
    let data = this.samples;
    if (this.still) {
      data = new Array(this.samples.length).fill(0);
      if (this.alive) BEAT.forEach((v, i) => { data[Math.floor(data.length / 2) + i] = v; });
    }
    ctx.strokeStyle = css.getPropertyValue(this.alive ? '--phosphor' : '--phosphor-dim').trim();
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = i * 2;
      const y = base - v * amp;
      if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y);
    });
    ctx.stroke();
  }
}

// ------------------------------------------------------------------ formatting

const gb = (bytes) => (bytes / 1073741824).toFixed(bytes > 1e11 ? 0 : 1);
const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
function stamp(ms) {
  const d = new Date(ms);
  const sameDay = d.toDateString() === new Date().toDateString();
  return (sameDay ? '' : d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ', ') +
    d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
function span(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (h >= 48) return `${Math.floor(h / 24)} days`;
  return h ? `${h} h ${m} min` : `${m} min`;
}
function ago(ms) {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 90) return `${s} s ago`;
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  return `at ${stamp(ms)}`;
}
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

let noticeTimer = null;
function notice(text, bad = false) {
  const box = $('notice');
  box.textContent = text;
  box.classList.toggle('bad', bad);
  box.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { box.hidden = true; }, bad ? 9000 : 5000);
}

// ------------------------------------------------------------------ app state

const RUNGS = [
  { key: 'awake', label: 'Awake', hint: 'Session open, screen on', op: 'power.wake', verb: 'wake it', done: 'Awake. Holding it up for 30 minutes.', ttl: 3600000 },
  { key: 'locked', label: 'Locked', hint: 'Everything keeps running behind the lock screen', op: 'power.lock', verb: 'lock', told: null, done: 'Laptop locked.' },
  { key: 'asleep', label: 'Asleep', hint: 'Held in memory, back within seconds', op: 'power.sleep', verb: 'put it to sleep', told: 'asleep', done: 'Going to sleep.' },
  { key: 'hibernating', label: 'Hibernating', hint: 'Saved to disk, draws no power', op: 'power.hibernate', verb: 'hibernate', told: 'hibernating', done: 'Hibernating.' },
  { key: 'off', label: 'Off', hint: 'Shut down. Unsaved work is lost', op: 'power.shutdown', args: { delay: 30 }, verb: 'shut down', told: 'off', danger: true, done: 'Shutting down in 30 seconds.', abortable: 'shutdown' },
];
const EXTRAS = {
  restart: { key: 'restart', op: 'power.restart', args: { delay: 30 }, verb: 'restart', danger: true, done: 'Restarting in 30 seconds.', abortable: 'restart' },
  screen: { key: 'screen', op: 'power.display_off', verb: 'turn the screen off', done: 'Screen off.' },
};

const ui = { link: null, alive: false, vitals: null, net: null, target: null, view: 'pulse',
             recordAlarm: null, relayDown: false, lastPersist: 0, abortTimer: null,
             lastVitals: 0, lastSessionTry: 0 };
let trace = null;

function powerState() {
  const rec = ui.link.rec;
  if (ui.alive) return ui.vitals?.locked ? 'locked' : 'awake';
  if (rec.told && ['asleep', 'hibernating', 'off'].includes(rec.told.state)) return rec.told.state;
  return 'silent';
}

// ------------------------------------------------------------------ pulse view

function renderState() {
  const rec = ui.link.rec;
  const state = powerState();
  const words = { awake: 'Awake', locked: 'Locked', asleep: 'Asleep', hibernating: 'Hibernating', off: 'Off', silent: 'Silent' };
  $('host').textContent = rec.host || 'Linked laptop';
  $('state').textContent = words[state];
  document.querySelector('.monitor').classList.toggle('is-silent', !ui.alive);

  let sub;
  if (ui.relayDown) sub = 'This phone cannot reach the relay. Check your connection.';
  else if (ui.alive) sub = `Pulse ${ago(rec.lastSeenAt)}` + (ui.vitals?.ssid ? ` on ${ui.vitals.ssid}` : '');
  else if (state !== 'silent') sub = `Told to ${rec.told.verb} at ${clock(rec.told.at)}. No pulse since.`;
  else if (rec.lastSeenAt) sub = `Last pulse ${ago(rec.lastSeenAt)}. It may be asleep, off or offline.`;
  else sub = 'No pulse yet. Is the agent running on the laptop?';
  $('state-sub').textContent = sub;

  for (const btn of $('ladder').children) {
    const isNow = btn.dataset.key === state;
    btn.classList.toggle('is-now', isNow);
    btn.querySelector('.now').hidden = !isNow;
    btn.setAttribute('aria-checked', String(ui.target?.key === btn.dataset.key));
  }
  trace.setAlive(ui.alive);
  renderHold();
}

function renderHold() {
  const t = ui.target;
  const bar = $('holdbar');
  if (!t) { bar.hidden = true; return; }
  bar.hidden = false;
  const btn = $('hold-btn');
  const note = $('hold-note');
  const state = powerState();
  btn.classList.toggle('danger', Boolean(t.danger));

  if (t.key === 'awake' && ui.alive) {
    btn.hidden = true;
    note.textContent = state === 'locked'
      ? 'Unlocking takes your hands on the laptop. Revenant never carries your Windows password.'
      : 'It is already awake.';
    note.hidden = false;
    return;
  }
  btn.hidden = false;
  if (t.key === 'awake') {
    $('hold-label').textContent = 'Hold to queue: wake it';
    note.textContent = wakeNote();
  } else if (ui.alive) {
    $('hold-label').textContent = `Hold to ${t.verb}`;
    note.textContent = t.danger ? 'There is a 30 second grace period, and you can cancel during it.' : '';
  } else {
    $('hold-label').textContent = `Hold to queue: ${t.verb}`;
    note.textContent = 'The laptop is silent. A queued command is carried out if it checks in within 12 hours, then expires.';
  }
  note.hidden = !note.textContent;
}

function wakeNote() {
  const w = ui.link.rec.wake;
  if (!w || !w.every_min) return 'Wake check-ins are switched off on the laptop, so this only lands if someone opens it within the hour.';
  if (w.armed === false) return 'Windows was not allowing wake timers when the laptop last reported (they are off on battery by default), so this may only land when someone opens it.';
  return `The laptop wakes itself every ${w.every_min} minutes to check in. It should be up within that time, and then stays up for 30 minutes.`;
}

async function sendPower(t) {
  const link = ui.link;
  const queued = !ui.alive;
  try {
    const res = await link.command(t.op, t.args || {},
      { ttl: queued ? (t.ttl || QUEUE_TTL) : 60000, wait: queued ? 6000 : 15000, label: t.verb });
    if (!res.ok) return notice(`The laptop could not ${t.verb}: ${res.data?.error || 'no reason given'}`, true);
    notice(t.done + (res.data?.simulated ? ' (simulated)' : ''));
    if (t.told) {
      link.rec.told = { state: t.told, verb: t.verb.replace('put it to sleep', 'sleep'), at: Date.now() };
      link.save();
    }
    if (t.abortable) showAbort(t.abortable, res.data?.delay ?? 30);
  } catch (err) {
    if (err.code === 'timeout') {
      notice(t.key === 'awake' ? 'Queued. The laptop picks this up at its next check-in.'
        : queued ? `Queued. The laptop will ${t.verb.replace('put it to sleep', 'go to sleep')} if it checks in within 12 hours.`
        : 'Sent, but the laptop has not answered yet.');
    } else {
      notice('Could not reach the relay. Nothing was sent.', true);
    }
  }
  ui.target = null;
  renderState();
}

function showAbort(what, seconds) {
  const btn = $('abort-btn');
  btn.hidden = false;
  btn.textContent = `Cancel ${what}`;
  $('holdbar').hidden = false;
  clearTimeout(ui.abortTimer);
  ui.abortTimer = setTimeout(() => { btn.hidden = true; }, seconds * 1000);
  btn.onclick = async () => {
    btn.hidden = true;
    try {
      const res = await ui.link.command('power.abort', {}, { label: 'cancel' });
      notice(res.ok ? `Cancelled the ${what}.` : `Could not cancel: ${res.data?.error || 'too late'}`, !res.ok);
      if (res.ok) { ui.link.rec.told = null; ui.link.save(); }
    } catch { notice('The cancel did not get through.', true); }
  };
}

// Press and hold: a tap can never send a command by accident.
function holdable(btn, onDone) {
  let timer = null;
  const start = (e) => {
    if (btn.disabled || timer) return;
    e.preventDefault();
    btn.classList.add('is-holding');
    timer = setTimeout(() => { cancel(); onDone(); }, HOLD_MS);
  };
  const cancel = () => {
    clearTimeout(timer);
    timer = null;
    btn.classList.remove('is-holding');
  };
  btn.addEventListener('pointerdown', start);
  for (const name of ['pointerup', 'pointerleave', 'pointercancel', 'blur']) btn.addEventListener(name, cancel);
  btn.addEventListener('keydown', (e) => { if ((e.key === ' ' || e.key === 'Enter') && !e.repeat) start(e); });
  btn.addEventListener('keyup', cancel);
  btn.addEventListener('contextmenu', (e) => e.preventDefault());
}

function row(dl, term, value, tone) {
  const wrap = el('div');
  wrap.append(el('dt', '', term), el('dd', tone || '', value));
  dl.append(wrap);
}

function renderVitals() {
  const dl = $('vitals');
  const list = $('procs');
  dl.replaceChildren();
  list.replaceChildren();
  const v = ui.vitals;
  if (!v || !ui.alive) {
    row(dl, 'Readings', ui.link.rec.lastSeenAt ? 'Paused while the laptop is silent' : 'Waiting for the first pulse');
  } else {
    if (v.battery) row(dl, 'Battery', `${v.battery.pct}%, ${v.battery.plugged ? 'on mains' : 'on battery'}`,
      !v.battery.plugged && v.battery.pct < 20 ? 'warn' : '');
    row(dl, 'Processor', `${Math.round(v.cpu)}% busy`);
    row(dl, 'Memory', `${gb(v.mem.used)} of ${gb(v.mem.total)} GB`);
    if (v.disk) row(dl, 'Disk', `${gb(v.disk.free)} GB free`);
    const net = ui.net?.state;
    row(dl, 'Network', (v.ssid || 'Connected') + (net === 'captive' ? ', stuck at sign-in page' : ''), net === 'captive' ? 'warn' : '');
    if (ui.net?.logins) row(dl, 'Wi-Fi sign-ins redone', String(ui.net.logins));
    row(dl, 'Awake for', span(v.up_s));
    const w = ui.link.rec.wake;
    if (w) row(dl, 'Wake check-in', !w.every_min ? 'Off' : w.armed === false ? 'Blocked by Windows' : `Every ${w.every_min} min`,
      w.every_min && w.armed === false ? 'warn' : '');
    if (w?.hold_s) row(dl, 'Held awake', `${Math.ceil(w.hold_s / 60)} more min`);
    for (const p of v.procs || []) {
      const li = el('li');
      li.append(el('span', 'pname', p.name), el('span', 'pnum', `${p.cpu.toFixed(1)}%`), el('span', 'pnum', `${gb(p.mem)} GB`));
      list.append(li);
    }
  }
  if (ui.recordAlarm) row(dl, 'Record', ui.recordAlarm, 'bad');
  else if (ui.link.rec.anchor) row(dl, 'Record', `${ui.link.rec.anchor.n} entries, history consistent`);
}

// The phone remembers the newest record head it has seen. If the laptop later
// shows a shorter or different history, someone rewrote the record.
function checkAnchor(head) {
  if (!head || typeof head.n !== 'number') return;
  const rec = ui.link.rec;
  const a = rec.anchor;
  if (a && (head.n < a.n || (head.n === a.n && head.h !== a.h))) {
    ui.recordAlarm = `History changed: was ${a.n} entries, laptop now shows ${head.n}`;
    return;
  }
  if (!a || head.n !== a.n) { rec.anchor = { n: head.n, h: head.h }; ui.link.dirty = true; }
}

// ------------------------------------------------------------------ shell view

function shellPrint(text, cls) {
  const out = $('shell-out');
  out.append(el('span', cls || '', text + '\n'));
  out.scrollTop = out.scrollHeight;
}

async function runShell(command) {
  if (!ui.alive) return notice('The laptop is silent. Shell commands are never queued.', true);
  const cwd = $('shell-cwd').textContent;
  shellPrint(`${cwd} ${command}`, 'cmd');
  $('shell-run').disabled = true;
  try {
    const res = await ui.link.command('shell.exec', { cmd: command }, { wait: 45000, label: 'shell command' });
    if (!res.ok) shellPrint(res.data?.error || 'Refused.', 'fail');
    else {
      const d = res.data;
      if (d.out) shellPrint(d.out);
      if (d.truncated) shellPrint('(output cut to the last 40,000 characters)', 'meta');
      if (d.timed_out) shellPrint('(stopped: the command ran past its time limit)', 'fail');
      else if (d.code) shellPrint(`(exit code ${d.code})`, 'fail');
      if (d.cwd) $('shell-cwd').textContent = `PS ${d.cwd}>`;
    }
  } catch (err) {
    shellPrint(err.code === 'timeout' ? 'No answer from the laptop within 45 seconds.' : 'Could not reach the relay.', 'fail');
  }
  $('shell-run').disabled = false;
}

// ------------------------------------------------------------------ record view

function describe(kind, d = {}) {
  switch (kind) {
    case 'cmd': return [`Command: ${d.op}`, d.op === 'shell.exec' ? d.args?.cmd : (d.args?.path || d.args?.name || '')];
    case 'cmd.refused': return [`Refused ${d.op}`, d.why];
    case 'reject': return ['Rejected an envelope', d.why];
    case 'identity.created': return ['Laptop keys created', d.fp];
    case 'pair.opened': return ['Pairing window opened'];
    case 'pair.accepted': return ['Phone linked', d.name];
    case 'link.revoked': return ['Phone unlinked', d.why];
    case 'agent.start': return ['Agent started', d.version ? `version ${d.version}` : ''];
    case 'agent.stop': return ['Agent stopped'];
    case 'net': return [`Network went from ${d.from} to ${d.to}`];
    case 'net.portal_login': return ['Redid the Wi-Fi sign-in', d.exit === 0 ? '' : `exit ${d.exit ?? d.error}`];
    case 'cmd.file': return ['File'];
    case 'net.fallback': return [`Tried fallback network ${d.ssid}`];
    case 'wake': return ['Woke up', `after ${span(d.after_s)} down`];
    case 'wake.timer': return [d.armed ? `Wake timer armed, every ${d.every_min} min` : 'Windows refused the wake timer'];
    default:
      if (kind.startsWith('power.')) return [`${kind.slice(6)} ${d.ok ? 'carried out' : 'failed'}`, d.ok ? '' : d.note];
      return [kind];
  }
}

async function loadRecord() {
  const verdict = $('record-verdict');
  if (!ui.alive) {
    verdict.className = 'verdict';
    verdict.textContent = 'The laptop is silent. The record loads when it is awake.';
    return;
  }
  verdict.className = 'verdict';
  verdict.textContent = 'Loading and checking';
  try {
    const res = await ui.link.command('audit.tail', { n: 60 }, { label: 'record' });
    if (!res.ok) throw new Error(res.data?.error);
    const chain = await P.verifyChain(res.data.entries);
    const anchor = ui.link.rec.anchor;
    const anchored = chain.find((e) => anchor && e.n === anchor.n);
    const rewritten = Boolean(ui.recordAlarm) || (anchored && anchored.h !== anchor.h);
    const firstBad = chain.find((e) => !e.good);

    if (rewritten) {
      verdict.className = 'verdict bad';
      verdict.textContent = 'This is not the history this phone saw before. The record was rewritten.';
    } else if (firstBad || !res.data.intact) {
      verdict.className = 'verdict bad';
      verdict.textContent = `Chain broken at entry ${firstBad?.n ?? res.data.broken_at}. Something edited or removed history.`;
    } else {
      verdict.className = 'verdict good';
      verdict.textContent = `Chain intact. ${res.data.total} entries, newest ${chain.length} re-checked on this phone.`;
    }
    const list = $('record-list');
    list.replaceChildren();
    for (const e of chain.slice().reverse()) {
      const [what, detail] = describe(e.kind || 'unreadable entry', e.data);
      const li = el('li', (e.good ? '' : 'is-broken ') + (['reject', 'cmd.refused'].includes(e.kind) ? 'is-refusal' : ''));
      li.append(el('span', 'when', e.ts ? `${stamp(e.ts)}, entry ${e.n}` : 'unreadable'), el('span', 'what', what));
      if (detail) li.append(el('span', 'detail', String(detail)));
      list.append(li);
    }
  } catch (err) {
    verdict.className = 'verdict bad';
    verdict.textContent = err.code === 'timeout' ? 'The laptop did not answer.' : 'Could not load the record.';
  }
}

// ------------------------------------------------------------------ link view

async function renderLink() {
  const rec = ui.link.rec;
  const dl = $('link-facts');
  dl.replaceChildren();
  row(dl, 'Laptop', rec.host || 'not yet known');
  row(dl, 'Linked', stamp(rec.linkedAt));
  row(dl, 'Pairing code', rec.sas.replace(/^(\d{3})(\d{3})$/, '$1 $2'));
  row(dl, 'This phone\u2019s key', rec.signFp || await P.fingerprint(rec.signPub));
  row(dl, 'Laptop\u2019s key', rec.laptopFp || await P.fingerprint(rec.aSign));
  row(dl, 'Session keys', ui.link.session ? 'fresh for this session, never stored' : 'none open');
  row(dl, 'Keys kept', DEMO ? 'nowhere (demo)' : 'on this phone, not readable by any script');
  row(dl, 'Relay', new URL(RELAY).host);
}

async function unlink() {
  if (!DEMO) {
    try { await ui.link.command('link.revoke', {}, { wait: 4000 }); } catch { /* laptop may be silent */ }
    await idb.del('link');
  }
  location.replace('/');
}

// ------------------------------------------------------------------ files view

const files = { path: '', busy: false };
const FILE_CHUNK = 48 * 1024;
const FILE_MAX = 25 * 1048576;

function fileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

function fileStatus(text, tone = '') {
  const box = $('files-status');
  box.className = 'verdict ' + tone;
  box.textContent = text;
}

async function loadFiles(path = files.path) {
  if (!ui.alive) return fileStatus('The laptop is silent. Files load when it is awake.');
  try {
    const res = await ui.link.command('file.list', { path }, { label: 'folder' });
    if (!res.ok) return fileStatus(res.data?.error || 'Could not open that folder.', 'bad');
    files.path = res.data.path;
    $('files-path').textContent = res.data.path || 'Shared folders';
    const list = $('files-list');
    list.replaceChildren();
    if (res.data.path) list.append(fileRow({ name: 'Up one level', dir: true, up: true, path: res.data.parent || '' }));
    for (const entry of res.data.entries) list.append(fileRow(entry));
    fileStatus(res.data.more ? 'Showing the first 300 items.' : res.data.entries.length ? '' : 'This folder is empty.');
  } catch {
    fileStatus('The laptop did not answer.', 'bad');
  }
}

function fileRow(entry) {
  const li = el('li');
  const btn = el('button', 'frow' + (entry.dir ? ' is-dir' : ''));
  btn.type = 'button';
  btn.append(el('span', 'fname', entry.name + (entry.dir && !entry.up ? '/' : '')),
    el('span', 'fsize', entry.dir ? '' : fileSize(entry.size)));
  btn.addEventListener('click', () => (entry.dir ? loadFiles(entry.path) : pullFile(entry)));
  li.append(btn);
  return li;
}

// Fetches a file piece by piece, then checks the whole thing against the
// SHA-256 the laptop reported before handing it to the phone's downloads.
async function pullFile(entry) {
  if (files.busy) return;
  if (entry.size > FILE_MAX) return fileStatus(`${entry.name} is over the 25 MB limit.`, 'bad');
  files.busy = true;
  try {
    const parts = [];
    let offset = 0;
    let sha = null;
    for (;;) {
      const res = await ui.link.command('file.read', { path: entry.path, offset }, { wait: 30000, label: 'file' });
      if (!res.ok) throw new Error(res.data?.error || 'the laptop refused');
      const chunk = P.b64uDec(res.data.data);
      parts.push(chunk);
      offset += chunk.length;
      sha = res.data.sha256 || sha;
      fileStatus(`Fetching ${entry.name}: ${Math.round((100 * offset) / Math.max(1, res.data.size))}%`);
      if (res.data.eof) break;
      if (!chunk.length) throw new Error('the file changed while it was being read');
    }
    const blob = new Blob(parts);
    const digest = P.hex(new Uint8Array(await crypto.subtle.digest('SHA-256', await blob.arrayBuffer())));
    if (sha && digest !== sha) throw new Error('the copy does not match the original');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = entry.name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    fileStatus(`Saved ${entry.name} to this phone. Checksum matches.`, 'good');
  } catch (err) {
    fileStatus(`Could not fetch ${entry.name}: ${err.code === 'timeout' ? 'the laptop stopped answering' : err.message}.`, 'bad');
  }
  files.busy = false;
}

async function pushFile(file) {
  if (files.busy) return;
  if (!ui.alive) return fileStatus('The laptop is silent. Files are never queued.', 'bad');
  if (file.size > FILE_MAX) return fileStatus(`${file.name} is over the 25 MB limit.`, 'bad');
  files.busy = true;
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    const sha256 = P.hex(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
    let offset = 0;
    let res;
    do {
      const end = Math.min(buf.length, offset + FILE_CHUNK);
      res = await ui.link.command('file.write', {
        name: file.name, offset, data: P.b64u(buf.subarray(offset, end)), final: end >= buf.length, sha256,
      }, { wait: 30000, label: 'file' });
      if (!res.ok) throw new Error(res.data?.error || 'the laptop refused');
      offset = end;
      fileStatus(`Sending ${file.name}: ${Math.round((100 * offset) / Math.max(1, buf.length))}%`);
    } while (offset < buf.length);
    fileStatus(`Sent. The laptop saved it as ${res.data.saved}.`, 'good');
  } catch (err) {
    fileStatus(`Could not send ${file.name}: ${err.code === 'timeout' ? 'the laptop stopped answering' : err.message}.`, 'bad');
  }
  files.busy = false;
}

// ------------------------------------------------------------------ desktop

// The desktop session itself runs in RustDesk. Revenant checks the laptop is
// up, fetches its RustDesk ID over the sealed link and hands off to that app.
async function openDesktop() {
  if (!ui.alive) return notice('The laptop is silent. Wake it first, then open its desktop.', true);
  try {
    const res = await ui.link.command('desktop.info', {}, { label: 'desktop' });
    const id = res.data?.id;
    if (!res.ok || !/^\d{6,12}$/.test(id || '')) return notice(res.data?.error || 'RustDesk is not set up on the laptop.', true);
    notice(`RustDesk ID ${id}.` + (res.data.running ? ' Opening RustDesk.' : ' RustDesk is not running on the laptop.'));
    if (!DEMO) location.href = `rustdesk://connection/new/${id}`;
  } catch {
    notice('The laptop did not answer.', true);
  }
}

// ------------------------------------------------------------------ views

function show(view) {
  ui.view = view;
  for (const name of ['pair', 'pulse', 'shell', 'files', 'record', 'link']) $(`v-${name}`).hidden = name !== view;
  for (const btn of $('tabs').children) {
    if (btn.dataset.view === view) btn.setAttribute('aria-current', 'page'); else btn.removeAttribute('aria-current');
  }
  $('tabs').hidden = view === 'pair';
  if (trace) { trace.run(view === 'pulse'); if (view === 'pulse') trace.resize(); }
  if (view === 'record') loadRecord();
  if (view === 'files') loadFiles();
  if (view === 'link') renderLink();
  scrollTo(0, 0);
}

function buildLadder() {
  const ladder = $('ladder');
  for (const r of RUNGS) {
    const btn = el('button', 'rung');
    btn.type = 'button';
    btn.dataset.key = r.key;
    btn.setAttribute('role', 'radio');
    const name = el('span', 'name', r.label);
    const now = el('span', 'now', 'now');
    now.hidden = true;
    name.append(now);
    btn.append(name, el('span', 'hint', r.hint));
    btn.addEventListener('click', () => {
      ui.target = ui.target?.key === r.key ? null : r;
      renderState();
      if (ui.target) $('holdbar').scrollIntoView({ block: 'nearest' });
    });
    ladder.append(btn);
  }
  for (const btn of document.querySelectorAll('[data-extra]')) {
    btn.addEventListener('click', () => { ui.target = EXTRAS[btn.dataset.extra]; renderState(); $('holdbar').scrollIntoView({ block: 'nearest' }); });
  }
  holdable($('hold-btn'), () => { if (ui.target?.op) sendPower(ui.target); });
  holdable($('unlink-btn'), unlink);
}

function attach(link) {
  ui.link = link;
  trace = new Trace($('ecg'));

  link.on('presence', ({ age }) => {
    const rec = link.rec;
    ui.relayDown = false;
    ui.alive = age !== null && age !== undefined && age < ALIVE_MS;
    if (ui.alive) {
      rec.lastSeenAt = Date.now() - age;
      trace.beat();
      if (rec.told && Date.now() - rec.told.at > 90000) rec.told = null;
      if (Date.now() - ui.lastPersist > 20000) { ui.lastPersist = Date.now(); link.save(); }
      // Telemetry only travels inside a session. If none is open, or the laptop
      // has gone quiet on this one (it restarted), open a fresh session.
      const now = Date.now();
      if ((!link.session || now - ui.lastVitals > 12000) && !link.opening && now - ui.lastSessionTry > 10000) {
        ui.lastSessionTry = now;
        link.session = null;
        link.ensureSession().catch(() => {});
      }
    }
    renderState();
    if (!ui.alive) renderVitals();
  });
  link.on('vitals', (ev) => {
    if (Date.now() - ev.ts > 20000) return;   // stale, queued while the app was closed
    ui.vitals = ev.v;
    ui.lastVitals = Date.now();
    ui.net = ev.net;
    if (ev.wake) link.rec.wake = ev.wake;
    if (ev.v.host && link.rec.host !== ev.v.host) { link.rec.host = ev.v.host; link.dirty = true; }
    checkAnchor(ev.audit);
    renderState();
    renderVitals();
  });
  link.on('notice', (ev) => notice(ev.text, ev.level === 'error'));
  link.on('late', ({ label, ok, data }) =>
    notice(ok ? `The laptop checked in and carried out: ${label}.` : `Queued ${label} failed: ${data?.error || 'refused'}`, !ok));
  link.on('forgery', () => notice('Dropped an envelope that failed authentication.', true));
  link.on('relay-down', () => { ui.relayDown = true; ui.alive = false; renderState(); });

  renderState();
  renderVitals();
  show('pulse');
  link.start();
}

// ------------------------------------------------------------------ pairing

function pairStage(stage, message) {
  for (const name of ['intro', 'replace', 'working', 'sas']) $(`pair-${name}`).hidden = name !== stage;
  if (stage === 'working') $('pair-status').textContent = message;
  $('pair-error').hidden = true;
  show('pair');
}

function pairError(message) {
  pairStage('intro');
  $('pair-error').textContent = message;
  $('pair-error').hidden = false;
}

function deviceName() {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'Android phone';
  if (/iPhone|iPad/i.test(ua)) return 'iPhone';
  return 'Browser';
}

async function pair(codeText) {
  let code;
  try { code = P.parsePairCode(codeText); } catch (err) { return pairError(err.message); }
  pairStage('working', 'Making keys on this phone');
  let rec;
  try {
    const keys = await P.generatePhoneKeys(false);
    const key = await P.pairKey(keys.dh.privateKey, code.secret, code.aDh, keys.dhPub);
    const body = await P.sealPair(key, keys.dhPub, { sign_pub: P.b64u(keys.signPub), name: deviceName() });
    $('pair-status').textContent = 'Introducing this phone to the laptop';
    await rpc('rv_post', { p_token: code.token, p_dir: 0, p_body: body });
    rec = {
      token: code.token, aSign: code.aSign, aDh: code.aDh,
      sign: keys.sign, dh: keys.dh, signPub: keys.signPub, dhPub: keys.dhPub,
      sas: await P.sas(code.aSign, code.aDh, keys.signPub, keys.dhPub),
      confirmed: false, host: null, linkedAt: Date.now(),
      ctr: 0, after: 0, lastSeenAt: null, told: null, anchor: null,
    };
    await idb.set('link', rec);
  } catch (err) {
    if (err.status) return pairError('The relay does not know this code. It may have expired; run the pair command again.');
    if (err.name === 'NotSupportedError') return pairError('This browser cannot make Ed25519 or X25519 keys. Update Chrome and try again.');
    return pairError('Could not reach the relay. Check this phone\u2019s connection and try again.');
  }

  const link = new Link(rec);
  await link.init();
  $('pair-status').textContent = 'Waiting for the laptop to answer';
  const answered = await new Promise((resolve) => {
    const giveUp = setTimeout(() => resolve(null), 40000);
    link.on('paired', (ev) => { clearTimeout(giveUp); resolve(ev); });
    link.start();
  });
  link.stop();
  if (!answered) {
    await idb.del('link');
    return pairError('The laptop did not answer. Check that the pair command is still running; the code lasts ten minutes and works once.');
  }
  rec.host = answered.host;
  await idb.set('link', rec);
  $('sas-digits').textContent = rec.sas.replace(/^(\d{3})(\d{3})$/, '$1 $2');
  pairStage('sas');
  if (answered.sas !== rec.sas) {
    $('pair-error').textContent = `The laptop reported ${answered.sas}, which does not match. Remove this link.`;
    $('pair-error').hidden = false;
  }
  $('sas-yes').onclick = async () => { rec.confirmed = true; await idb.set('link', rec); location.replace('/'); };
  $('sas-no').onclick = async () => { await idb.del('link'); location.replace('/'); };
}

// ------------------------------------------------------------------ start

async function main() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
  buildLadder();
  for (const btn of $('tabs').children) btn.addEventListener('click', () => show(btn.dataset.view));
  $('shell-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const input = $('shell-in');
    const command = input.value.trim();
    if (!command) return;
    input.value = '';
    runShell(command);
  });
  $('record-load').addEventListener('click', loadRecord);
  $('desktop-btn').addEventListener('click', openDesktop);
  $('files-up').addEventListener('change', (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (file) pushFile(file);
  });
  $('pair-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const text = $('pair-code').value.trim().replace(/^.*#p=/, '').split('&')[0];
    if (text) startPairing(text);
  });

  if (DEMO) {
    $('demo-strip').hidden = false;
    const demo = new DemoLink();
    await demo.init();
    return attach(demo);
  }
  if (!P.supported()) return pairError('This browser is missing the cryptography Revenant relies on.');

  // The pairing code arrives in the URL fragment, which browsers never send
  // to any server. Take it and wipe it from the address bar straight away.
  const fromUrl = location.hash.startsWith('#p=') ? location.hash.slice(3).split('&')[0] : null;
  if (fromUrl) history.replaceState(null, '', location.pathname);

  const rec = await idb.get('link').catch(() => null);
  if (fromUrl) return startPairing(fromUrl, rec);
  if (!rec) return pairStage('intro');
  if (!rec.confirmed) {
    $('sas-digits').textContent = rec.sas.replace(/^(\d{3})(\d{3})$/, '$1 $2');
    pairStage('sas');
    $('sas-yes').onclick = async () => { rec.confirmed = true; await idb.set('link', rec); location.replace('/'); };
    $('sas-no').onclick = async () => { await idb.del('link'); location.replace('/'); };
    return;
  }
  const link = new Link(rec);
  await link.init();
  attach(link);
}

async function startPairing(code, existing) {
  const rec = existing === undefined ? await idb.get('link').catch(() => null) : existing;
  if (rec && rec.confirmed) {
    $('replace-host').textContent = rec.host || 'a laptop';
    pairStage('replace');
    $('replace-yes').onclick = () => { if (ui.link) ui.link.stop(); pair(code); };
    $('replace-no').onclick = () => location.replace('/');
    return;
  }
  pair(code);
}

main();
