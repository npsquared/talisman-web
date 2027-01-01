// Talisman link protocol, browser side (also runs in Node 20+ for tests).
// See docs/PROTOCOL.md. Uses only WebCrypto: P-256 ECDH, HKDF-SHA-256, AES-256-GCM.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const MSG = { HELLO: 0x01, DATA: 0x02, REVEAL: 0x03, HELLO_REPLY: 0x81, READY: 0x83, ERROR: 0x8f };
export const PROTO_VERSION = 2;
const NO_MATCH = 0xff;
const MAX_TAGS = 4;
export const CMD = {
  INFO: 0x01, SETUP: 0x02, UNLOCK: 0x03, LOCK: 0x04, CHANGE_PW: 0x05, SET_TIME: 0x06, SETTINGS: 0x07,
  PAIR: 0x08, PAIRS: 0x09, UNPAIR: 0x0a, FACTORY_RESET: 0x0b,
  LIST: 0x10, GET: 0x11, PUT: 0x12, DELETE: 0x13, CODE: 0x14, TYPE: 0x15, EXPORT_SECRET: 0x16, ALLOW_EXPORT: 0x17,
};
export const EVT = { ACCEPTED: 0xe1, LOCKED: 0xe2 };
export const ST = {
  OK: 0, BAD_REQUEST: 1, LOCKED: 2, NOT_SET_UP: 3, ALREADY_SET_UP: 4, WRONG_PASSWORD: 5, WAIT: 6,
  NOT_FOUND: 7, FULL: 8, NOT_ACCEPTED: 9, DENIED: 10, NO_TIME: 11, NO_KEYBOARD: 12, STORAGE: 13,
  TOO_BIG: 14, UNKNOWN_CMD: 15,
};
export const T = {
  STATE: 0x01, COUNT: 0x02, CAPACITY: 0x03, VERSION: 0x04, NAME: 0x05, TIME_OK: 0x06, FAILS: 0x07, WAIT: 0x08,
  AUTOLOCK: 0x09, PRESS_TO_TYPE: 0x0a, PAIRED: 0x0b, KDF_ITERS: 0x0c, ORIENT: 0x0d, BLUETOOTH: 0x0e,
  PASSWORD: 0x10, NEW_PASSWORD: 0x11, TIME: 0x12, LABEL: 0x13, PAIR_ID: 0x14, PAIR_KEY: 0x15, OFFSET: 0x16, NEXT: 0x17,
  ID: 0x20, TITLE: 0x21, USER: 0x22, PASS: 0x23, URL: 0x24, NOTES: 0x25, HAS_TOTP: 0x26, TOTP_SECRET: 0x27,
  TOTP_DIGITS: 0x28, TOTP_PERIOD: 0x29, TOTP_ALGO: 0x2a, CODE: 0x2b, REMAIN: 0x2c, WHAT: 0x2d,
};
export const TYPE = { USER: 1, PASS: 2, LOGIN: 3, CODE: 4 };
export const LINK_ERR = { 1: 'version mismatch', 2: 'bad hello', 3: 'keys did not match', 4: 'not accepted on the device', 5: 'busy, try again in a moment' };

// Thrown when the stick speaks an older link protocol (firmware before 0.2.0).
export class OldFirmwareError extends Error {
  constructor() { super('This Talisman has older firmware. Update it to 0.2.0 or newer to use this web app.'); this.oldFirmware = true; }
}

const STATUS_TEXT = {
  1: 'Bad request', 2: 'Talisman is locked', 3: 'Talisman is not set up yet', 4: 'Talisman is already set up',
  5: 'Wrong password', 6: 'Too many wrong passwords, wait a bit', 7: 'Not found', 8: 'The vault is full',
  9: 'Press BOOT on Talisman to accept this browser first', 10: 'BOOT was not pressed in time',
  11: "Talisman's clock isn't set", 12: 'Talisman is not plugged into a computer',
  13: 'Storage error on Talisman', 14: 'Too big', 15: 'Unknown command',
};

export class TalismanError extends Error {
  constructor(status, fields) {
    super(STATUS_TEXT[status] || `Error ${status}`);
    this.status = status;
    this.fields = fields;
  }
}

// ---------- TLV ----------

export function tlv(fields) {
  // fields: array of [tag, value]; value: string | number (u8) | {u16} | {u32} | {u64} | Uint8Array
  const parts = [];
  for (const [tag, v] of fields) {
    let b;
    if (v instanceof Uint8Array) b = v;
    else if (typeof v === 'string') b = enc.encode(v);
    else if (typeof v === 'number') b = Uint8Array.of(v & 0xff);
    else if (v && 'u16' in v) b = Uint8Array.of(v.u16 & 0xff, (v.u16 >> 8) & 0xff);
    else if (v && 'u32' in v) b = le(v.u32, 4);
    else if (v && 'u64' in v) b = le(v.u64, 8);
    else throw new Error('bad TLV value');
    const h = Uint8Array.of(tag, b.length & 0xff, b.length >> 8);
    parts.push(h, b);
  }
  return concat(...parts);
}

function le(n, bytes) {
  const out = new Uint8Array(bytes);
  let x = BigInt(n);
  for (let i = 0; i < bytes; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}

export function parseTlv(b) {
  const list = [];
  let p = 0;
  while (p + 3 <= b.length) {
    const tag = b[p], len = b[p + 1] | (b[p + 2] << 8);
    if (p + 3 + len > b.length) break;
    list.push([tag, b.subarray(p + 3, p + 3 + len)]);
    p += 3 + len;
  }
  return new Fields(list);
}

export class Fields {
  constructor(list) { this.list = list; }
  raw(tag) { const f = this.list.find(([t]) => t === tag); return f ? f[1] : undefined; }
  has(tag) { return this.raw(tag) !== undefined; }
  str(tag) { const v = this.raw(tag); return v === undefined ? undefined : dec.decode(v); }
  num(tag) {
    const v = this.raw(tag);
    if (v === undefined) return undefined;
    let x = 0n;
    for (let i = v.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(v[i]);
    return Number(x);
  }
  // Split a repeated list into records, each starting at `first`
  groups(first) {
    const out = [];
    let cur = null;
    for (const f of this.list) {
      if (f[0] === first) { cur = []; out.push(cur); }
      if (cur) cur.push(f);
    }
    return out.map((l) => new Fields(l));
  }
}

export function concat(...arrs) {
  const n = arrs.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

const sha256 = async (b) => new Uint8Array(await subtle.digest('SHA-256', b));

function nonce(dir, seq) {
  const n = new Uint8Array(12);
  n[0] = dir;
  n[8] = seq & 0xff; n[9] = (seq >>> 8) & 0xff; n[10] = (seq >>> 16) & 0xff; n[11] = (seq >>> 24) & 0xff;
  return n;
}

// ---------- the link ----------

// transport: { write(Uint8Array): Promise, onData: set by the link, close(): void }
export class TalismanLink {
  // pairings: [{ id, key }], newest first; the stick picks the one it knows (at most 4 are offered)
  constructor(transport, { pairings = [] } = {}) {
    this.t = transport;
    this.pairings = pairings.slice(0, MAX_TAGS);
    this.pairing = null;
    this.rx = new Uint8Array(0);
    this.pending = new Map();
    this.nextId = 1;
    this.seqTx = 0;
    this.seqRx = 0;
    this.sendChain = Promise.resolve();
    this.rxChain = Promise.resolve();
    this.onEvent = () => {};
    this.onClose = () => {};
    this.accepted = false;
    this.closed = false;
    t_bind(this);
  }

  // Handshake (protocol v2): HELLO carries only a commitment to our key, so the stick's key is
  // fixed before ours is seen; REVEAL then sends our key and a tag for each pairing we hold.
  // Resolves with { code, paired, pairing } once the stick is READY; call waitAccepted() next.
  async hello() {
    this.ecdh = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    this.clientPub = new Uint8Array(await subtle.exportKey('raw', this.ecdh.publicKey));
    this.commit = await sha256(concat(enc.encode('TLNK2 commit'), this.clientPub));
    const p = new Promise((resolve, reject) => { this.helloWait = { resolve, reject }; });
    this.acceptedPromise = new Promise((resolve, reject) => { this.acceptWait = { resolve, reject }; });
    this.acceptedPromise.catch(() => {});
    await this.sendFrame(concat(Uint8Array.of(MSG.HELLO, PROTO_VERSION), this.commit));
    return p;
  }

  // A new browser is accepted by the BOOT press (the ACCEPTED event). A paired browser gets no
  // event: the first reply that decrypts proves the keys, so ask for INFO to get one.
  async waitAccepted() {
    if (this.paired && !this.accepted) await this.request(CMD.INFO);
    return this.acceptedPromise;
  }

  async sendFrame(payload) {
    const f = new Uint8Array(2 + payload.length);
    f[0] = payload.length & 0xff;
    f[1] = payload.length >> 8;
    f.set(payload, 2);
    await this.t.write(f);
  }

  onBytes(chunk) {
    this.rx = concat(this.rx, chunk);
    while (this.rx.length >= 2) {
      const len = this.rx[0] | (this.rx[1] << 8);
      if (this.rx.length < 2 + len) break;
      const frame = this.rx.slice(2, 2 + len);
      this.rx = this.rx.slice(2 + len);
      this.rxChain = this.rxChain.then(() => this.onFrame(frame)).catch((e) => this.fail(e));
    }
  }

  async onFrame(f) {
    if (f[0] === MSG.HELLO_REPLY) return this.onHelloReply(f);
    if (f[0] === MSG.READY) return this.onReady(f);
    if (f[0] === MSG.ERROR) {
      // a stick from before 0.2.0 doesn't understand our HELLO
      if (!this.devPub && (f[1] === 1 || f[1] === 2)) return this.fail(new OldFirmwareError());
      return this.fail(new Error(`Talisman closed the link: ${LINK_ERR[f[1]] || f[1]}`));
    }
    if (f[0] !== MSG.DATA || !this.kd2c) return;
    const seq = f[1] | (f[2] << 8) | (f[3] << 16) | (f[4] << 24);
    if (seq !== this.seqRx) throw new Error('out of order message');
    const plain = new Uint8Array(await subtle.decrypt(
      { name: 'AES-GCM', iv: nonce(2, seq), additionalData: f.subarray(0, 5), tagLength: 128 }, this.kd2c, f.subarray(5)));
    this.seqRx++;
    const kind = plain[0];
    if (kind >= 0xe0) {
      if (kind === EVT.ACCEPTED) this.markAccepted();
      this.onEvent(kind, parseTlv(plain.subarray(2)));
      return;
    }
    // any response proves the keys (paired links have no ACCEPTED event)
    if (this.paired) this.markAccepted();
    const w = this.pending.get(plain[1]);
    if (!w) return;
    this.pending.delete(plain[1]);
    const status = plain[2];
    const fields = parseTlv(plain.subarray(3));
    if (status === ST.OK) w.resolve(fields);
    else w.reject(new TalismanError(status, fields));
  }

  markAccepted() {
    if (this.accepted) return;
    this.accepted = true;
    this.acceptWait?.resolve();
  }

  async onHelloReply(f) {
    if (this.devPub || f.length !== 2 + 65) throw new Error('bad reply from Talisman');
    if (f[1] !== PROTO_VERSION) throw new OldFirmwareError();
    this.devPub = f.slice(2, 67);
    const msg = concat(enc.encode('TLNK2 pair'), this.commit, this.devPub);
    const tags = [];
    for (const pr of this.pairings) {
      const k = await subtle.importKey('raw', pr.key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      tags.push(new Uint8Array(await subtle.sign('HMAC', k, msg)).subarray(0, 16));
    }
    await this.sendFrame(concat(Uint8Array.of(MSG.REVEAL), this.clientPub, Uint8Array.of(tags.length), ...tags));
  }

  async onReady(f) {
    if (!this.devPub || this.kd2c || f.length !== 2) throw new Error('bad reply from Talisman');
    const match = f[1];
    if (match !== NO_MATCH && match >= this.pairings.length) throw new Error('bad reply from Talisman');
    this.paired = match !== NO_MATCH;
    this.pairing = this.paired ? this.pairings[match] : null;
    const pubKey = await subtle.importKey('raw', this.devPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const z = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: pubKey }, this.ecdh.privateKey, 256));
    const th = await sha256(concat(enc.encode('TLNK2'), this.commit, this.clientPub, this.devPub, Uint8Array.of(match)));
    const ikm = this.paired ? concat(z, this.pairing.key) : z;
    const hk = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const okm = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: th, info: enc.encode('talisman link v2') }, hk, 512));
    this.kc2d = await subtle.importKey('raw', okm.subarray(0, 32), 'AES-GCM', false, ['encrypt']);
    this.kd2c = await subtle.importKey('raw', okm.subarray(32, 64), 'AES-GCM', false, ['decrypt']);
    const ch = await sha256(concat(enc.encode('talisman code'), th));
    const c = (((ch[0] << 24) >>> 0) + (ch[1] << 16) + (ch[2] << 8) + ch[3]) % 1000000;
    const s = String(c).padStart(6, '0');
    this.code = `${s.slice(0, 3)} ${s.slice(3)}`;
    this.helloWait?.resolve({ code: this.code, paired: this.paired, pairing: this.pairing });
  }

  // Send a command; resolves with the response Fields or rejects with TalismanError.
  request(cmd, fields = []) {
    const id = this.nextId;
    this.nextId = this.nextId === 255 ? 1 : this.nextId + 1;
    const body = concat(Uint8Array.of(cmd, id), tlv(fields));
    const p = new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
    this.sendChain = this.sendChain.then(async () => {
      const seq = this.seqTx++;
      const hdr = Uint8Array.of(MSG.DATA, seq & 0xff, (seq >>> 8) & 0xff, (seq >>> 16) & 0xff, (seq >>> 24) & 0xff);
      const ct = new Uint8Array(await subtle.encrypt(
        { name: 'AES-GCM', iv: nonce(1, seq), additionalData: hdr, tagLength: 128 }, this.kc2d, body));
      await this.sendFrame(concat(hdr, ct));
    }).catch((e) => this.fail(e));
    return p;
  }

  fail(e) {
    if (this.closed) return;
    this.closed = true;
    this.helloWait?.reject(e);
    this.acceptWait?.reject(e);
    for (const w of this.pending.values()) w.reject(e);
    this.pending.clear();
    this.onClose(e);
  }

  close() {
    this.fail(new Error('closed'));
    try { this.t.close?.(); } catch { /* ignore */ }
  }
}

function t_bind(link) {
  link.t.onData = (chunk) => link.onBytes(chunk);
  link.t.onClose = () => link.fail(new Error('Talisman disconnected'));
}

// ---------- higher-level helpers ----------

export async function listAll(link) {
  const out = [];
  let off = 0;
  for (;;) {
    const f = await link.request(CMD.LIST, [[T.OFFSET, { u16: off }]]);
    for (const g of f.groups(T.ID)) {
      out.push({ id: g.num(T.ID), title: g.str(T.TITLE), user: g.str(T.USER), url: g.str(T.URL), hasTotp: !!g.num(T.HAS_TOTP) });
    }
    const next = f.num(T.NEXT);
    if (next === undefined || next === 0xffff) break;
    off = next;
  }
  return out;
}

export function entryFields(e) {
  const f = [];
  if (e.id !== undefined && e.id !== null) f.push([T.ID, { u16: e.id }]);
  f.push([T.TITLE, e.title || ''], [T.USER, e.user || ''], [T.PASS, e.pass || ''], [T.URL, e.url || ''], [T.NOTES, e.notes || '']);
  if (e.totpSecret !== undefined) f.push([T.TOTP_SECRET, e.totpSecret]);
  if (e.totpDigits) f.push([T.TOTP_DIGITS, e.totpDigits], [T.TOTP_PERIOD, e.totpPeriod || 30], [T.TOTP_ALGO, e.totpAlgo || 1]);
  return f;
}

export function readEntry(f) {
  return {
    id: f.num(T.ID), title: f.str(T.TITLE), user: f.str(T.USER), pass: f.str(T.PASS), url: f.str(T.URL),
    notes: f.str(T.NOTES), hasTotp: !!f.num(T.HAS_TOTP),
    totpDigits: f.num(T.TOTP_DIGITS), totpPeriod: f.num(T.TOTP_PERIOD), totpAlgo: f.num(T.TOTP_ALGO),
  };
}

// RFC 4648 base32 (for 2FA secrets typed or scanned as text, and otpauth:// links)
export function base32Decode(s) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = s.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, val = 0;
  const out = [];
  for (const ch of clean) {
    const i = alpha.indexOf(ch);
    if (i < 0) throw new Error('That 2FA key has characters base32 does not use');
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Uint8Array.from(out);
}

export function base32Encode(b) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, val = 0, out = '';
  for (const x of b) {
    val = (val << 8) | x;
    bits += 8;
    while (bits >= 5) { out += alpha[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alpha[(val << (5 - bits)) & 31];
  return out;
}

export function parseOtpauth(uri) {
  const u = new URL(uri);
  if (u.protocol !== 'otpauth:' || u.hostname !== 'totp') throw new Error('Only otpauth://totp links are supported');
  const label = decodeURIComponent(u.pathname.replace(/^\//, ''));
  const p = u.searchParams;
  const algo = { SHA1: 1, SHA256: 2, SHA512: 3 }[(p.get('algorithm') || 'SHA1').toUpperCase()] || 1;
  const [issuerFromLabel, account] = label.includes(':') ? label.split(':', 2) : [null, label];
  return {
    secret: base32Decode(p.get('secret') || ''),
    issuer: p.get('issuer') || issuerFromLabel || '',
    account: (account || '').trim(),
    digits: Number(p.get('digits') || 6),
    period: Number(p.get('period') || 30),
    algo,
  };
}
