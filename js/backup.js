// Talisman backups: a JSON file, encrypted in the browser with a backup password.
//   { "format": "talisman-backup", "version": 1,
//     "kdf": { "name": "PBKDF2-SHA256", "iterations": 600000, "salt": b64 },
//     "cipher": { "name": "AES-256-GCM", "iv": b64 }, "data": b64 }
// data decrypts to { exported, device, entries: [{ title, user, pass, url, notes, totp? }] },
// totp = { secret (base32), digits, period, algo ("SHA1" | "SHA256" | "SHA512") }.

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const ITERATIONS = 600000;

async function keyFrom(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function sealBackup(payload, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await keyFrom(password, salt, ITERATIONS);
  const aad = enc.encode('talisman-backup v1');
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key,
    enc.encode(JSON.stringify(payload))));
  return JSON.stringify({
    format: 'talisman-backup', version: 1,
    kdf: { name: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: b64(salt) },
    cipher: { name: 'AES-256-GCM', iv: b64(iv) },
    data: b64(ct),
  }, null, 2);
}

export async function openBackup(text, password) {
  let f;
  try { f = JSON.parse(text); } catch { throw new Error('That file is not a Talisman backup'); }
  if (f.format !== 'talisman-backup' || f.version !== 1) throw new Error('That file is not a Talisman backup');
  const key = await keyFrom(password, unb64(f.kdf.salt), f.kdf.iterations);
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.cipher.iv), additionalData: enc.encode('talisman-backup v1') },
      key, unb64(f.data));
  } catch {
    throw new Error('Wrong backup password (or the file was changed)');
  }
  return JSON.parse(dec.decode(plain));
}
