// Talisman web app: connect over Bluetooth or USB, unlock, and manage logins and 2FA codes.
// Nothing here talks to a server: every request goes to the stick over an encrypted link.

import {
  CMD, EVT, ST, T, TYPE, TalismanLink, TalismanError, listAll, entryFields, readEntry,
  base32Decode, base32Encode, parseOtpauth,
} from './link.js';
import {
  hasBluetooth, hasUsb, pickBluetooth, pickUsb, findKnownUsb, openKnownUsb, watchUsb, bluetoothAvailable,
} from './transports.js';
import { allPairings, addPairing, forgetPairing } from './store.js';
import { sealBackup, openBackup } from './backup.js';

const app = document.getElementById('app');
const topRight = document.getElementById('top-right');
const dlg = document.getElementById('dlg');
const toastEl = document.getElementById('toast');

const S = {
  link: null, transport: null, info: null, entries: [], filter: '',
  wasPaired: false, remember: false, closing: false,
};

// ---------- tiny DOM helpers (text is always set with textContent) ----------

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const show = (...nodes) => app.replaceChildren(...nodes);
const btn = (text, onclick, cls = '') => h('button', { class: `btn ${cls}`, type: 'button', onclick }, text);
const field = (label, input) => h('label', { class: 'field' }, h('span', {}, label), input);

// Copied passwords and codes are wiped from the clipboard after 30 s. Browsers only let a page
// write the clipboard while it has focus, so if it doesn't then, it is wiped when focus returns.
const CLIPBOARD_CLEAR_MS = 30000;
let clipTimer;
async function copySecret(text) {
  await navigator.clipboard.writeText(text);
  clearTimeout(clipTimer);
  clipTimer = setTimeout(clearClipboard, CLIPBOARD_CLEAR_MS);
}
function clearClipboard() {
  navigator.clipboard.writeText('').catch(() => window.addEventListener('focus', clearClipboard, { once: true }));
}

let toastTimer;
function toast(text, bad = false, ms = 3500) {
  toastEl.textContent = text;
  toastEl.className = `toast${bad ? ' bad' : ''}`;
  toastEl.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toastEl.hidden = true; }, ms);
}

const NOT_FOUND = 'No Talisman found. Plug it into this device, or for Bluetooth make sure it is powered and close by and press BOOT on it (Bluetooth stays on for 2 minutes after that, after plugging it in, or after a browser disconnects), then try again.';

function errText(e) {
  if (e instanceof TalismanError) return e.message;
  if (e && e.name === 'NotFoundError') {
    if (/adapter|bluetooth.*(off|disabled|not available)/i.test(e.message || '')) return 'Bluetooth is off on this device. Turn it on, or connect by USB.';
    return NOT_FOUND;
  }
  if (e && (e.name === 'NetworkError' || e.name === 'InvalidStateError') && S.connecting) {
    return 'Talisman is busy in another tab or program. Close it there, then try again.';
  }
  if (e && e.name === 'SecurityError') return 'The browser blocked the connection. Open this page over https:// (or localhost).';
  return (e && e.message) || String(e);
}

async function busy(button, fn) {
  const old = button?.textContent;
  if (button) { button.disabled = true; }
  try { return await fn(); } finally { if (button) { button.disabled = false; button.textContent = old; } }
}

function closeDialog() { if (dlg.open) dlg.close(); dlg.replaceChildren(); }
function openDialog(...nodes) { dlg.replaceChildren(...nodes); if (!dlg.open) dlg.showModal(); }

// ---------- connect ----------

let stopWatch = () => {};

function screenConnect(msg) {
  topRight.replaceChildren();
  stopWatch();
  const ble = hasBluetooth(), usb = hasUsb();
  const err = h('p', { class: 'err' }, msg || '');
  const found = h('div', { class: 'stack' });
  const go = (kind, device) => async (ev) => busy(ev.currentTarget, async () => {
    err.textContent = '';
    try { await connect(kind, device); } catch (e) { S.link?.close(); S.link = null; screenConnect(errText(e)); }
  });
  const bleBtn = ble ? btn('Connect by Bluetooth', go('ble'), 'primary big') : null;
  const usbBtn = usb ? btn('Connect by USB', go('usb'), ble ? 'big' : 'primary big') : null;
  const bleNote = h('p', { class: 'muted small' });
  show(h('div', { class: 'center' },
    h('div', { class: 'card stack' },
      h('h1', {}, 'Connect your Talisman'),
      h('p', { class: 'muted' }, 'Plug it in, or keep it close for Bluetooth. Your logins stay on the stick: this page only shows what you ask for.'),
      found, bleBtn, usbBtn, bleNote,
      !ble && !usb ? h('p', { class: 'err' }, 'This browser can’t reach Talisman. Use Chrome or Edge on a computer, or Chrome on an Android phone.') : null,
      !usb && ble ? h('p', { class: 'muted small' }, 'USB isn’t available in this browser: use Bluetooth.') : null,
      err,
    ),
    h('p', { class: 'muted small' }, 'Talisman shows a 6-digit code the first time a browser connects. Check it matches, then press BOOT.'),
  ));
  // A stick this browser already knows over USB connects with one click, no picker.
  const look = async () => {
    const d = await findKnownUsb().catch(() => null);
    found.replaceChildren(...(d ? [
      h('p', { class: 'found' }, h('span', { class: 'dot' }), ' Talisman is plugged in'),
      btn('Connect', go('usb-known', d), 'primary big'),
    ] : []));
    if (d) { bleBtn?.classList.remove('primary'); usbBtn?.classList.remove('primary'); }
    else if (bleBtn) bleBtn.classList.add('primary');
    else usbBtn?.classList.add('primary');
  };
  look();
  stopWatch = watchUsb(look);
  if (ble) {
    bluetoothAvailable().then((on) => {
      if (on) return;
      bleBtn.disabled = true;
      bleBtn.classList.remove('primary');
      usbBtn?.classList.add('primary');
      bleNote.textContent = 'Bluetooth is off or missing on this device.';
    });
  }
}

function withTimeout(p, ms, text) {
  return Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(text)), ms))]);
}

async function connect(kind, device) {
  S.connecting = true;
  let t;
  try {
    t = kind === 'ble' ? await pickBluetooth() : kind === 'usb-known' ? await openKnownUsb(device) : await pickUsb();
  } finally { S.connecting = false; }
  stopWatch();
  const link = new TalismanLink(t, { pairings: await allPairings() });
  S.link = link; S.transport = t; S.closing = false;
  link.onClose = (e) => { if (S.link === link) { S.link = null; closeDialog(); if (!S.closing) screenConnect(errText(e)); } };
  link.onEvent = (kind) => { if (kind === EVT.LOCKED && S.link === link) { closeDialog(); refresh().catch(() => {}); } };
  const r = await withTimeout(link.hello(), 8000, 'Talisman didn’t answer. Unplug it, plug it back in, and try again.');
  S.wasPaired = r.paired;
  S.pairing = r.pairing;
  if (!r.paired) {
    show(h('div', { class: 'center' }, h('div', { class: 'card' },
      h('h1', {}, 'Press BOOT on Talisman'),
      h('p', { class: 'muted' }, 'Check that Talisman shows this code:'),
      h('div', { class: 'code gold' }, r.code),
      h('p', { class: 'muted small' }, 'Only press BOOT if the codes match. You have a minute.'),
      btn('Cancel', () => { S.closing = true; link.close(); screenConnect(); }, 'ghost'),
    )));
  }
  try {
    await (r.paired ? withTimeout(link.waitAccepted(), 8000, 'Talisman didn’t answer. Unplug it, plug it back in, and try again.') : link.waitAccepted());
  } catch (e) {
    // a saved key the stick can't read: drop it, so the next try asks for a BOOT press instead
    if (r.pairing && /keys did not match/.test(e.message || '')) {
      await forgetPairing(r.pairing.id).catch(() => {});
      throw new Error('This browser’s saved key no longer works on Talisman. Connect again and press BOOT.');
    }
    throw e;
  }
  await syncClock();
  await refresh();
}

// The stick has no battery clock. Before the password it only takes a clock that isn't set
// yet or a small nudge, so the clock is sent again right after unlocking.
function syncClock() {
  return S.link?.request(CMD.SET_TIME, [[T.TIME, { u64: Math.floor(Date.now() / 1000) }]]).catch(() => {});
}

function disconnect() {
  S.closing = true;
  S.link?.close();
  S.link = null;
  closeDialog();
  screenConnect();
}

async function refresh() {
  S.info = {};
  await readInfo();
  renderTop();
  if (S.info.state === 0) return screenSetup();
  if (S.info.state === 1) return screenUnlock();
  return screenVault();
}

function renderTop() {
  const i = S.info;
  topRight.replaceChildren(...[
    h('span', { class: 'hide-sm' }, h('span', { class: 'dot' }), ' ', i.name || 'Talisman', ` · ${S.transport?.id.startsWith('ble') ? 'Bluetooth' : 'USB'}`),
    i.state === 2 ? btn('Lock', async () => { await S.link.request(CMD.LOCK).catch(() => {}); await refresh(); }, 'icon') : null,
    btn('Disconnect', disconnect, 'icon ghost'),
  ].filter(Boolean));
}

async function maybePair() {
  if (S.wasPaired || !S.remember) return;
  try {
    const label = `${navigator.userAgentData?.platform || navigator.platform || 'Browser'} browser`.slice(0, 32);
    const f = await S.link.request(CMD.PAIR, [[T.LABEL, label]]);
    S.pairing = { id: f.raw(T.PAIR_ID).slice(), key: f.raw(T.PAIR_KEY).slice(), label, at: Date.now() };
    await addPairing(S.pairing);
    S.wasPaired = true;
  } catch (e) { toast(`Couldn’t remember this browser: ${errText(e)}`, true); }
}

function rememberBox() {
  if (S.wasPaired) return null;
  const cb = h('input', { type: 'checkbox', checked: S.remember, onchange: (e) => { S.remember = e.target.checked; } });
  return h('label', { class: 'check' }, cb,
    h('span', {}, 'Remember this browser, so next time it connects without a BOOT press (the master password is still needed). Leave it off on a shared computer.'));
}

// ---------- set up / unlock ----------

function screenSetup() {
  const pw = h('input', { type: 'password', autocomplete: 'new-password', minlength: 8, maxlength: 128 });
  const pw2 = h('input', { type: 'password', autocomplete: 'new-password', maxlength: 128 });
  const err = h('p', { class: 'err' });
  const go = async (ev) => busy(ev.currentTarget, async () => {
    err.textContent = '';
    if (pw.value.length < 8) { err.textContent = 'Use at least 8 characters.'; return; }
    if (pw.value !== pw2.value) { err.textContent = 'The two passwords differ.'; return; }
    ev.currentTarget.textContent = 'Setting up…';
    try {
      await S.link.request(CMD.SETUP, [[T.PASSWORD, pw.value]]);
      pw.value = pw2.value = '';
      await syncClock();
      await maybePair();
      await refresh();
    } catch (e) { err.textContent = errText(e); }
  });
  show(h('div', { class: 'center' }, h('form', { class: 'card stack', onsubmit: (e) => e.preventDefault() },
    h('h1', {}, 'Set up Talisman'),
    h('p', { class: 'muted' }, 'Pick a master password. It unlocks the stick and can’t be recovered: if you forget it, the only way back is erasing everything.'),
    field('Master password', pw), field('Type it again', pw2),
    rememberBox(), err,
    h('button', { class: 'btn primary big', type: 'submit', onclick: go }, 'Set up'),
  )));
  pw.focus();
}

function screenUnlock() {
  const i = S.info;
  const pw = h('input', { type: 'password', autocomplete: 'current-password', maxlength: 128 });
  const err = h('p', { class: 'err' }, i.wait ? `Too many wrong passwords. Try again in ${i.wait} s.` : '');
  const go = async (ev) => busy(ev.currentTarget, async () => {
    err.textContent = '';
    ev.currentTarget.textContent = 'Unlocking…';
    try {
      await S.link.request(CMD.UNLOCK, [[T.PASSWORD, pw.value]]);
      pw.value = '';
      await syncClock();
      await maybePair();
      await refresh();
    } catch (e) {
      if (e.status === ST.WRONG_PASSWORD) err.textContent = `Wrong password (${e.fields.num(T.FAILS)} in a row).`;
      else if (e.status === ST.WAIT) err.textContent = `Too many wrong passwords. Try again in ${e.fields.num(T.WAIT)} s.`;
      else err.textContent = errText(e);
      pw.select();
    }
  });
  show(h('div', { class: 'center' },
    h('form', { class: 'card stack', onsubmit: (e) => e.preventDefault() },
      h('h1', {}, `Unlock ${i.name || 'Talisman'}`),
      field('Master password', pw), rememberBox(), err,
      h('button', { class: 'btn primary big', type: 'submit', onclick: go }, 'Unlock'),
    ),
    h('p', { class: 'muted small' }, 'Forgot it? ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); confirmReset(); } }, 'Erase Talisman and start again')),
  ));
  pw.focus();
}

// ---------- the vault ----------

const hostOf = (u) => { try { return new URL(u.includes('://') ? u : `https://${u}`).hostname; } catch { return u; } };

async function screenVault() {
  S.entries = await listAll(S.link);
  S.entries.sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base' }));
  const search = h('input', { type: 'search', placeholder: 'Search logins', value: S.filter, oninput: (e) => { S.filter = e.target.value; draw(); } });
  const list = h('div', { class: 'list' });
  const head = h('div', { class: 'row' },
    h('div', { class: 'grow' }, search),
    btn('+ Add', () => editEntry(null), 'primary'),
    btn('Settings', screenSettings),
  );
  const count = h('p', { class: 'muted small' });
  function draw() {
    const q = S.filter.trim().toLowerCase();
    const shown = S.entries.filter((e) => !q || `${e.title} ${e.user} ${e.url}`.toLowerCase().includes(q));
    count.textContent = `${S.entries.length} of ${S.info.capacity} logins${q ? ` · ${shown.length} match` : ''}`;
    list.replaceChildren(...(shown.length ? shown.map(row) : [h('div', { class: 'empty' },
      S.entries.length ? 'Nothing matches.' : 'No logins yet. Add one, or restore a backup in Settings.')]));
  }
  show(head, h('div', { class: 'spacer' }), count, list);
  draw();
}

function row(e) {
  const sub = [e.user, e.url && hostOf(e.url)].filter(Boolean).join(' · ');
  return h('div', { class: 'item' },
    h('div', { class: 'avatar' }, (e.title[0] || '?').toUpperCase()),
    h('div', { class: 'grow' },
      h('div', { class: 't' }, e.title, e.hasTotp ? h('span', { class: 'badge' }, '2FA') : null),
      h('div', { class: 's' }, sub || ' '),
    ),
    btn('Type', () => typeMenu(e), 'icon'),
    e.hasTotp ? btn('Code', () => showCode(e), 'icon') : null,
    btn('Open', () => editEntry(e), 'icon ghost'),
  );
}

// Auto-type: the stick types as a USB keyboard into whatever has focus on the computer it is plugged into.
function typeMenu(e) {
  const what = (w, label) => btn(label, () => { closeDialog(); doType(e, w); }, 'big');
  openDialog(h('div', { class: 'stack' },
    h('h2', {}, `Type ${e.title}`),
    h('p', { class: 'muted small' }, S.info.pressToType
      ? 'Talisman will wait: click into the field you want filled, then press BOOT.'
      : 'After you pick, you have 4 seconds to click into the field you want filled.'),
    what(TYPE.LOGIN, 'Username, Tab, password, Enter'),
    what(TYPE.USER, 'Username only'),
    what(TYPE.PASS, 'Password only'),
    e.hasTotp ? what(TYPE.CODE, '2FA code') : null,
    btn('Cancel', closeDialog, 'ghost'),
  ));
}

async function doType(e, what) {
  try {
    if (!S.info.pressToType) {
      for (let s = 4; s > 0; s--) { toast(`Typing in ${s}… click into the field now`, false, 1100); await new Promise((r) => setTimeout(r, 1000)); }
    } else {
      toast('Click into the field, then press BOOT on Talisman', false, 30000);
    }
    await S.link.request(CMD.TYPE, [[T.ID, { u16: e.id }], [T.WHAT, what]]);
    toast('Typed');
  } catch (err) { toast(errText(err), true); }
}

async function showCode(e) {
  const codeEl = h('div', { class: 'code' }, '··· ···');
  const fill = h('i');
  fill.style.width = '100%';
  const left = h('p', { class: 'muted small' });
  let timer, cur = '';
  const load = async () => {
    const f = await S.link.request(CMD.CODE, [[T.ID, { u16: e.id }]]);
    cur = f.str(T.CODE);
    const remain = f.num(T.REMAIN), period = e.totpPeriod || 30;
    codeEl.textContent = cur.length === 6 ? `${cur.slice(0, 3)} ${cur.slice(3)}` : cur.length === 8 ? `${cur.slice(0, 4)} ${cur.slice(4)}` : cur;
    let r = remain;
    const tick = () => {
      left.textContent = `New code in ${r} s`;
      fill.style.width = `${Math.max(0, (r / period) * 100)}%`;
      if (r-- <= 0) { clearInterval(timer); if (dlg.open) load().catch(() => {}); }
    };
    clearInterval(timer);
    tick();
    timer = setInterval(tick, 1000);
  };
  openDialog(h('div', { class: 'stack' },
    h('h2', {}, e.title), codeEl, h('div', { class: 'bar' }, fill), left,
    h('div', { class: 'row' },
      btn('Copy', async () => { await copySecret(cur); toast('Code copied'); }, 'primary'),
      btn('Close', closeDialog, 'ghost')),
  ));
  dlg.addEventListener('close', () => clearInterval(timer), { once: true });
  try { await load(); } catch (err) { codeEl.textContent = ''; left.textContent = errText(err); }
}

function genPassword(n = 20) {
  const sets = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!#$%&*+-=?@^_'];
  const all = sets.join('');
  const pick = (s) => { const r = new Uint32Array(1); for (;;) { crypto.getRandomValues(r); if (r[0] < 4294967296 - (4294967296 % s.length)) return s[r[0] % s.length]; } };
  for (;;) {
    const p = Array.from({ length: n }, () => pick(all)).join('');
    if (sets.every((s) => [...p].some((c) => s.includes(c)))) return p;
  }
}

async function editEntry(summary) {
  let e = { title: '', user: '', pass: '', url: '', notes: '', hasTotp: false };
  if (summary) {
    try { e = readEntry(await S.link.request(CMD.GET, [[T.ID, { u16: summary.id }]])); } catch (err) { toast(errText(err), true); return; }
  }
  const title = h('input', { type: 'text', maxlength: 64, value: e.title, required: true });
  const user = h('input', { type: 'text', maxlength: 128, value: e.user, autocomplete: 'off' });
  const pass = h('input', { type: 'password', maxlength: 128, value: e.pass, autocomplete: 'new-password' });
  const url = h('input', { type: 'text', maxlength: 256, value: e.url, placeholder: 'example.com' });
  const notes = h('textarea', { maxlength: 512 }, e.notes);
  const totp = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: e.hasTotp ? 'Set (hidden). Paste a new key to replace it.' : 'Base32 key or otpauth:// link' });
  let removeTotp = false;
  const err = h('p', { class: 'err' });

  const toggle = btn('Show', () => { pass.type = pass.type === 'password' ? 'text' : 'password'; toggle.textContent = pass.type === 'password' ? 'Show' : 'Hide'; }, 'icon');
  const gen = btn('New', () => { pass.value = genPassword(); pass.type = 'text'; toggle.textContent = 'Hide'; }, 'icon');
  const copy = btn('Copy', async () => { await copySecret(pass.value); toast('Password copied, cleared in 30 s'); }, 'icon');
  const rm = e.hasTotp ? h('label', { class: 'check' }, h('input', { type: 'checkbox', onchange: (ev) => { removeTotp = ev.target.checked; } }), h('span', {}, 'Remove 2FA from this login')) : null;

  const save = async (ev) => busy(ev.currentTarget, async () => {
    err.textContent = '';
    const out = { id: summary?.id, title: title.value.trim(), user: user.value, pass: pass.value, url: url.value.trim(), notes: notes.value };
    if (!out.title) { err.textContent = 'Give it a name.'; return; }
    try {
      const k = totp.value.trim();
      if (k) {
        if (k.startsWith('otpauth://')) {
          const o = parseOtpauth(k);
          Object.assign(out, { totpSecret: o.secret, totpDigits: o.digits, totpPeriod: o.period, totpAlgo: o.algo });
          if (!out.user && o.account) out.user = o.account;
        } else {
          Object.assign(out, { totpSecret: base32Decode(k), totpDigits: 6, totpPeriod: 30, totpAlgo: 1 });
        }
        if (!out.totpSecret.length) throw new Error('That 2FA key is empty');
      } else if (removeTotp) {
        out.totpSecret = new Uint8Array(0);
      }
      await S.link.request(CMD.PUT, entryFields(out));
      closeDialog();
      toast(summary ? 'Saved' : 'Added');
      await screenVault();
    } catch (x) { err.textContent = errText(x); }
  });
  const del = summary ? btn('Delete', async (ev) => {
    if (!confirm(`Delete ${e.title}? This can’t be undone.`)) return;
    await busy(ev.currentTarget, async () => {
      try { await S.link.request(CMD.DELETE, [[T.ID, { u16: summary.id }]]); closeDialog(); toast('Deleted'); await screenVault(); } catch (x) { err.textContent = errText(x); }
    });
  }, 'danger ghost') : null;

  openDialog(h('form', { class: 'stack', onsubmit: (x) => x.preventDefault() },
    h('h2', {}, summary ? e.title : 'Add a login'),
    field('Name', title), field('Username or email', user),
    field('Password', h('div', { class: 'pw' }, h('div', { class: 'grow' }, pass), toggle, gen, copy)),
    field('Website', url), field('2FA key', totp), rm, field('Notes', notes), err,
    h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'submit', onclick: save }, 'Save'), btn('Cancel', closeDialog, 'ghost'), h('div', { class: 'grow' }), del),
  ));
  title.focus();
}

// ---------- settings ----------

async function readInfo() {
  const f = await S.link.request(CMD.INFO);
  Object.assign(S.info, {
    state: f.num(T.STATE), count: f.num(T.COUNT), capacity: f.num(T.CAPACITY), version: f.str(T.VERSION),
    name: f.str(T.NAME), fails: f.num(T.FAILS), wait: f.num(T.WAIT), autolock: f.num(T.AUTOLOCK),
    pressToType: !!f.num(T.PRESS_TO_TYPE), orient: f.num(T.ORIENT), paired: !!f.num(T.PAIRED),
    bluetooth: f.num(T.BLUETOOTH) !== 0,
  });
}

async function screenSettings() {
  try { await readInfo(); } catch (e) { toast(errText(e), true); return; }
  const i = S.info;
  const name = h('input', { type: 'text', maxlength: 24, value: i.name });
  const autolock = h('select', {}, ...[0, 1, 5, 10, 15, 30, 60, 120].map((m) =>
    h('option', { value: String(m), selected: m === i.autolock }, m === 0 ? 'Never' : `After ${m} min`)));
  const ptt = h('input', { type: 'checkbox', checked: i.pressToType });
  const bt = h('input', { type: 'checkbox', checked: i.bluetooth });
  const orient = h('select', {},
    h('option', { value: '0', selected: i.orient !== 1 }, 'USB plug on the right'),
    h('option', { value: '1', selected: i.orient === 1 }, 'USB plug on the left'));
  const msg = h('p', { class: 'err' });
  const saveSettings = async (ev) => busy(ev.currentTarget, async () => {
    try {
      await S.link.request(CMD.SETTINGS, [[T.NAME, name.value.trim() || 'Talisman'], [T.AUTOLOCK, { u16: Number(autolock.value) }],
        [T.PRESS_TO_TYPE, ptt.checked ? 1 : 0], [T.ORIENT, Number(orient.value)], [T.BLUETOOTH, bt.checked ? 1 : 0]]);
      await readInfo();
      renderTop();
      toast('Settings saved');
    } catch (e) { msg.textContent = errText(e); }
  });

  const pairsBox = h('div', { class: 'stack' });
  const loadPairs = async () => {
    const f = await S.link.request(CMD.PAIRS);
    const mine = S.pairing;
    const rows = f.groups(T.PAIR_ID).map((g) => {
      const id = g.raw(T.PAIR_ID);
      const isMe = mine && mine.id && id.every((b, k) => b === mine.id[k]);
      return h('div', { class: 'row' }, h('div', { class: 'grow' }, g.str(T.LABEL), isMe ? h('span', { class: 'badge' }, 'this browser') : null),
        btn('Remove', async () => {
          await S.link.request(CMD.UNPAIR, [[T.PAIR_ID, id]]);
          if (isMe) { await forgetPairing(id); S.pairing = null; S.wasPaired = false; }
          await loadPairs();
        }, 'icon danger ghost'));
    });
    pairsBox.replaceChildren(...(rows.length ? rows : [h('p', { class: 'muted small' }, 'No browsers remembered. Each new one needs a BOOT press.')]));
  };

  show(
    h('div', { class: 'row' }, btn('← Logins', screenVault, 'ghost'), h('div', { class: 'grow' })),
    h('div', { class: 'spacer' }),
    h('div', { class: 'card stack' },
      h('h2', {}, 'Talisman'),
      field('Name (shown on the screen)', name),
      field('Lock by itself', autolock),
      field('Screen', orient),
      h('label', { class: 'check' }, ptt, h('span', {}, 'Ask for a BOOT press before typing (recommended over Bluetooth)')),
      h('label', { class: 'check' }, bt, h('span', {}, 'Bluetooth. Turn it off if you only use USB; Talisman then can’t be seen over the air at all.')),
      msg,
      h('div', { class: 'row' }, btn('Save', saveSettings, 'primary'), h('span', { class: 'muted small' }, `Firmware ${i.version} · ${i.count} of ${i.capacity} logins`)),
    ),
    h('div', { class: 'card stack' },
      h('h2', {}, 'Backup'),
      h('p', { class: 'muted small' }, 'A backup is a file encrypted here in the browser with a password you pick. It includes 2FA keys, so Talisman asks for a BOOT press first.'),
      h('div', { class: 'row' }, btn('Save a backup', exportBackup), btn('Restore a backup', importBackup)),
    ),
    h('div', { class: 'card stack' }, h('h2', {}, 'Remembered browsers'), pairsBox),
    h('div', { class: 'card stack' },
      h('h2', {}, 'Security'),
      h('div', { class: 'row' }, btn('Change master password', changePassword), btn('Erase everything', confirmReset, 'danger')),
    ),
  );
  loadPairs().catch((e) => pairsBox.replaceChildren(h('p', { class: 'err' }, errText(e))));
}

function changePassword() {
  const a = h('input', { type: 'password', autocomplete: 'current-password' });
  const b = h('input', { type: 'password', autocomplete: 'new-password' });
  const c = h('input', { type: 'password', autocomplete: 'new-password' });
  const err = h('p', { class: 'err' });
  const go = async (ev) => busy(ev.currentTarget, async () => {
    err.textContent = '';
    if (b.value.length < 8) { err.textContent = 'Use at least 8 characters.'; return; }
    if (b.value !== c.value) { err.textContent = 'The new passwords differ.'; return; }
    try {
      await S.link.request(CMD.CHANGE_PW, [[T.PASSWORD, a.value], [T.NEW_PASSWORD, b.value]]);
      closeDialog();
      toast('Master password changed');
    } catch (e) { err.textContent = e.status === ST.WRONG_PASSWORD ? 'The current password is wrong.' : errText(e); }
  });
  openDialog(h('form', { class: 'stack', onsubmit: (e) => e.preventDefault() },
    h('h2', {}, 'Change master password'), field('Current password', a), field('New password', b), field('New password again', c), err,
    h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'submit', onclick: go }, 'Change'), btn('Cancel', closeDialog, 'ghost'))));
  a.focus();
}

function confirmReset() {
  const err = h('p', { class: 'err' });
  openDialog(h('div', { class: 'stack' },
    h('h2', {}, 'Erase everything?'),
    h('p', {}, 'All logins, 2FA keys, settings and remembered browsers on Talisman will be gone. Save a backup first if you can.'),
    h('p', { class: 'muted small' }, 'Talisman asks you to press BOOT to confirm.'),
    err,
    h('div', { class: 'row' },
      btn('Erase', async (ev) => busy(ev.currentTarget, async () => {
        ev.currentTarget.textContent = 'Press BOOT on Talisman…';
        try {
          await S.link.request(CMD.FACTORY_RESET);
          await forgetPairing(S.pairing?.id);
          S.pairing = null;
          S.wasPaired = false;
          closeDialog();
          toast('Talisman was erased');
          await refresh();
        } catch (e) { err.textContent = errText(e); }
      }), 'danger'),
      btn('Cancel', closeDialog, 'ghost')),
  ));
}

// ---------- backup ----------

const ALGOS = { 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' };

function backupPasswordDialog(title, intro, confirmTwice, action) {
  const a = h('input', { type: 'password', autocomplete: 'new-password' });
  const b = confirmTwice ? h('input', { type: 'password', autocomplete: 'new-password' }) : null;
  const err = h('p', { class: 'err' });
  const status = h('p', { class: 'muted small' });
  const go = async (ev) => busy(ev.currentTarget, async () => {
    err.textContent = '';
    if (confirmTwice && a.value.length < 8) { err.textContent = 'Use at least 8 characters.'; return; }
    if (confirmTwice && a.value !== b.value) { err.textContent = 'The passwords differ.'; return; }
    try { await action(a.value, (s) => { status.textContent = s; }); } catch (e) { err.textContent = errText(e); }
  });
  openDialog(h('form', { class: 'stack', onsubmit: (e) => e.preventDefault() },
    h('h2', {}, title), h('p', { class: 'muted small' }, intro),
    field('Backup password', a), b ? field('Type it again', b) : null, status, err,
    h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'submit', onclick: go }, 'Continue'), btn('Cancel', closeDialog, 'ghost'))));
  a.focus();
}

function exportBackup() {
  backupPasswordDialog('Save a backup', 'Pick a password for the backup file. You need it to restore; it can be different from the master password.', true,
    async (pw, say) => {
      say('Press BOOT on Talisman to allow the backup…');
      await S.link.request(CMD.ALLOW_EXPORT);
      const list = await listAll(S.link);
      const entries = [];
      for (const [k, s] of list.entries()) {
        say(`Reading ${k + 1} of ${list.length}…`);
        const e = readEntry(await S.link.request(CMD.GET, [[T.ID, { u16: s.id }]]));
        const secret = e.hasTotp ? (await S.link.request(CMD.EXPORT_SECRET, [[T.ID, { u16: s.id }]])).raw(T.TOTP_SECRET) : null;
        entries.push({
          title: e.title, user: e.user, pass: e.pass, url: e.url, notes: e.notes,
          ...(secret && secret.length ? { totp: { secret: base32Encode(secret), digits: e.totpDigits, period: e.totpPeriod, algo: ALGOS[e.totpAlgo] || 'SHA1' } } : {}),
        });
      }
      say('Encrypting…');
      const file = await sealBackup({ exported: new Date().toISOString(), device: S.info.name, entries }, pw);
      const a = h('a', { href: URL.createObjectURL(new Blob([file], { type: 'application/json' })), download: `talisman-backup-${new Date().toISOString().slice(0, 10)}.json` });
      document.body.append(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      closeDialog();
      toast(`Backup saved (${entries.length} logins)`);
    });
}

function importBackup() {
  const input = h('input', { type: 'file', accept: '.json,application/json' });
  input.addEventListener('change', () => {
    const file = input.files[0];
    if (!file) return;
    backupPasswordDialog('Restore a backup', `Logins from ${file.name} are added to Talisman. Ones already there (same name and username) are skipped.`, false,
      async (pw, say) => {
        say('Decrypting…');
        const data = await openBackup(await file.text(), pw);
        const have = new Set(S.entries.map((e) => `${e.title}\u0000${e.user}`));
        let added = 0, skipped = 0;
        for (const [k, e] of data.entries.entries()) {
          say(`Adding ${k + 1} of ${data.entries.length}…`);
          if (have.has(`${e.title}\u0000${e.user || ''}`)) { skipped++; continue; }
          const out = { title: e.title, user: e.user, pass: e.pass, url: e.url, notes: e.notes };
          if (e.totp) Object.assign(out, { totpSecret: base32Decode(e.totp.secret), totpDigits: e.totp.digits || 6, totpPeriod: e.totp.period || 30, totpAlgo: { SHA1: 1, SHA256: 2, SHA512: 3 }[e.totp.algo] || 1 });
          try { await S.link.request(CMD.PUT, entryFields(out)); } catch (x) { throw new Error(`${e.title}: ${errText(x)}`); }
          added++;
        }
        closeDialog();
        toast(`Restored ${added} logins${skipped ? `, skipped ${skipped} already there` : ''}`);
        await screenVault();
      });
  });
  input.click();
}

screenConnect();
