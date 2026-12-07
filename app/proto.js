// Revenant wire protocol, version 1, phone side.
// Mirrors agent/revenant/protocol.py byte for byte. Uses only WebCrypto, so
// private keys can be generated non-extractable: script on this page can ask
// the browser to sign with them but can never read them out.

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = globalThis.crypto.subtle;

const VERSION = 1;
const T_PAIR = 1;
const T_MSG = 2;
const CTX = 'revenant/v1';

export function b64u(u8) {
  let s = '';
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64uDec(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function cat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

async function sha256(u8) {
  return new Uint8Array(await subtle.digest('SHA-256', u8));
}

export function hex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function fingerprint(pubRaw) {
  return hex(await sha256(pubRaw)).slice(0, 16);
}

export function supported() {
  return Boolean(globalThis.crypto && subtle && globalThis.indexedDB !== null);
}

// ---------------------------------------------------------------- pairing

export function parsePairCode(code) {
  let raw;
  try { raw = b64uDec(code.trim()); } catch { throw new Error('That is not a pairing code.'); }
  if (raw.length !== 113 || raw[0] !== VERSION) throw new Error('That is not a pairing code.');
  return {
    token: b64u(raw.slice(1, 33)),
    aSign: raw.slice(33, 65),
    aDh: raw.slice(65, 97),
    secret: raw.slice(97, 113),
  };
}

export async function generatePhoneKeys(extractable = false) {
  const sign = await subtle.generateKey({ name: 'Ed25519' }, extractable, ['sign', 'verify']);
  const dh = await subtle.generateKey({ name: 'X25519' }, extractable, ['deriveBits']);
  return {
    sign,
    dh,
    signPub: new Uint8Array(await subtle.exportKey('raw', sign.publicKey)),
    dhPub: new Uint8Array(await subtle.exportKey('raw', dh.publicKey)),
  };
}

async function sharedSecret(dhPrivate, peerRaw) {
  const peer = await subtle.importKey('raw', peerRaw, { name: 'X25519' }, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, dhPrivate, 256));
}

async function hkdfAesKey(ikm, salt, info) {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function pairKey(dhPrivate, secret, aDh, pDh) {
  const shared = await sharedSecret(dhPrivate, aDh);
  return hkdfAesKey(shared, secret, cat(te.encode(CTX + ' pair'), aDh, pDh));
}

// Returns { p2a, a2p }: one key per direction.
export async function sessionKeys(dhPrivate, aSign, aDh, pSign, pDh) {
  const shared = await sharedSecret(dhPrivate, aDh);
  const transcript = await sha256(cat(te.encode(CTX + ' transcript'), aSign, aDh, pSign, pDh));
  return {
    p2a: await hkdfAesKey(shared, transcript, te.encode(CTX + ' p2a')),
    a2p: await hkdfAesKey(shared, transcript, te.encode(CTX + ' a2p')),
  };
}

export async function sas(aSign, aDh, pSign, pDh) {
  const d = await sha256(cat(te.encode(CTX + ' sas'), aSign, aDh, pSign, pDh));
  let n = 0n;
  for (let i = 0; i < 8; i++) n = (n << 8n) | BigInt(d[i]);
  return (n % 1000000n).toString().padStart(6, '0');
}

// ---------------------------------------------------------------- envelopes

export async function seal(key, obj) {
  const header = Uint8Array.of(VERSION, T_MSG);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: header }, key,
    te.encode(JSON.stringify(obj)));
  return b64u(cat(header, iv, new Uint8Array(ct)));
}

export async function open(key, body) {
  const raw = b64uDec(body);
  if (raw.length < 30 || raw[0] !== VERSION || raw[1] !== T_MSG) throw new Error('not a sealed envelope');
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: raw.slice(2, 14), additionalData: raw.slice(0, 2) }, key, raw.slice(14));
  const obj = JSON.parse(td.decode(plain));
  if (!obj || typeof obj !== 'object') throw new Error('envelope is not an object');
  return obj;
}

export async function sealPair(key, pDh, obj) {
  const header = cat(Uint8Array.of(VERSION, T_PAIR), pDh);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: header }, key,
    te.encode(JSON.stringify(obj)));
  return b64u(cat(header, iv, new Uint8Array(ct)));
}

// ---------------------------------------------------------------- sessions

// Forward secrecy. Each session mixes a fresh X25519 exchange into the keys.
// The ephemeral private key is non-extractable, lives only in memory and is
// dropped by the caller as soon as the session keys exist.
const T_SESS = 3;

export async function generateEphemeral() {
  const pair = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  return { key: pair.privateKey, pub: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)) };
}

export async function ephemeralSessionKeys(ephPrivate, fPub, dhPrivate, aSign, aDh, pSign, pDh, ePub, sid) {
  const ssEph = await sharedSecret(ephPrivate, fPub);
  const ssStatic = await sharedSecret(dhPrivate, aDh);
  const salt = await sha256(cat(te.encode(CTX + ' sess'), aSign, aDh, pSign, pDh, ePub, fPub));
  const ikm = cat(ssEph, ssStatic);
  return {
    p2a: await hkdfAesKey(ikm, salt, cat(te.encode(CTX + ' sess p2a'), sid)),
    a2p: await hkdfAesKey(ikm, salt, cat(te.encode(CTX + ' sess a2p'), sid)),
  };
}

export async function sealSession(key, sid, obj) {
  const header = cat(Uint8Array.of(VERSION, T_SESS), sid);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: header }, key,
    te.encode(JSON.stringify(obj)));
  return b64u(cat(header, iv, new Uint8Array(ct)));
}

// Which kind of envelope this is, and for a session envelope, which session.
export function envelopeKind(body) {
  const raw = b64uDec(body);
  return { type: raw[1], sid: raw[1] === T_SESS ? b64u(raw.slice(2, 10)) : null };
}

export async function openSession(key, body) {
  const raw = b64uDec(body);
  if (raw.length < 38 || raw[0] !== VERSION || raw[1] !== T_SESS) throw new Error('not a session envelope');
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: raw.slice(10, 22), additionalData: raw.slice(0, 10) }, key, raw.slice(22));
  const obj = JSON.parse(td.decode(plain));
  if (!obj || typeof obj !== 'object') throw new Error('envelope is not an object');
  return obj;
}

// ---------------------------------------------------------------- commands

export async function signCommand(signPrivate, cmd) {
  const text = JSON.stringify(cmd);
  const sig = await subtle.sign({ name: 'Ed25519' }, signPrivate,
    cat(te.encode(CTX + ' cmd'), te.encode(text)));
  return { c: text, s: b64u(new Uint8Array(sig)) };
}

// ---------------------------------------------------------------- audit record

export const GENESIS = '0'.repeat(64);

// Checks a run of record entries. Each entry's hash must be
// SHA-256(previous hash + "\n" + body), and must name the entry before it.
export async function verifyChain(entries) {
  const out = [];
  let prev = entries.length ? entries[0].prev : GENESIS;
  let broken = false;
  for (const e of entries) {
    let good = false;
    let parsed = null;
    try {
      const h = hex(await sha256(te.encode(e.prev + '\n' + e.b)));
      parsed = JSON.parse(e.b);
      good = !broken && e.prev === prev && h === e.h;
    } catch { good = false; }
    if (!good) broken = true;
    out.push({ good, n: parsed?.[0], ts: parsed?.[1], kind: parsed?.[2], data: parsed?.[3], h: e.h });
    prev = e.h;
  }
  return out;
}
