// What the browser remembers: the pairings (id + key) it got from Talisman sticks. Kept in
// IndexedDB on this computer only. A pairing lets the browser reconnect without a BOOT press;
// the master password is still needed to unlock.
//
// Since link protocol v2 the browser doesn't need to know which stick it is talking to: it
// offers a tag for each pairing it holds (newest first) and the stick picks the one it knows.
// Records are keyed by the pairing's id in hex (older versions keyed them by transport).

const DB = 'talisman';
const STORE = 'pairings';

function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function tx(mode, fn) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const t = d.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => resolve(req?.result);
    t.onerror = () => reject(t.error);
  });
}

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const same = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

// [{ id, key, label, at }], newest first
export async function allPairings() {
  const list = (await tx('readonly', (s) => s.getAll())) || [];
  return list.filter((p) => p && p.id && p.key).sort((a, b) => (b.at || 0) - (a.at || 0));
}

export const addPairing = (p) => tx('readwrite', (s) => s.put(p, hex(p.id)));

// Forget the pairing with this id, whatever key it was stored under.
export async function forgetPairing(id) {
  if (!id) return;
  const d = await db();
  await new Promise((resolve, reject) => {
    const t = d.transaction(STORE, 'readwrite');
    const req = t.objectStore(STORE).openCursor();
    req.onsuccess = () => {
      const c = req.result;
      if (!c) return;
      if (same(c.value?.id, id)) c.delete();
      c.continue();
    };
    t.oncomplete = () => resolve();
    t.onerror = () => reject(t.error);
  });
}
