// What the browser remembers: one pairing (id + key) per Talisman it has been paired with.
// Kept in IndexedDB on this computer only. A pairing lets the browser reconnect without a
// BOOT press; the master password is still needed to unlock.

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

export const getPairing = (key) => tx('readonly', (s) => s.get(key));
export const setPairing = (key, value) => tx('readwrite', (s) => s.put(value, key));
export const forgetPairing = (key) => tx('readwrite', (s) => s.delete(key));
