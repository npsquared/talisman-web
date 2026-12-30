// How the web app reaches Talisman: Web Bluetooth or WebUSB (Chrome and Edge).
// Both give the link the same shape: write(bytes), onData(bytes), onClose(), close(), id.

export const BLE_SERVICE = '8d135f2f-5193-4a3e-83e7-573585be83c4';
export const BLE_RX = '00bcda16-5910-4e09-934c-60eda21caca9'; // we write
export const BLE_TX = '8d5afc92-b4c3-437c-902f-a83f76bc7671'; // it notifies
export const USB_IDS = { vendorId: 0x1209, productId: 0x000a };
const USB_INTERFACE = 1;
const USB_EP = 2;

export const hasBluetooth = () => !!navigator.bluetooth;
export const hasUsb = () => !!navigator.usb;

class Bluetooth {
  constructor(device) {
    this.device = device;
    this.id = `ble:${device.id}`;
    this.label = device.name || 'Talisman';
    this.onData = () => {};
    this.onClose = () => {};
    this.queue = Promise.resolve();
  }

  async open() {
    this.device.addEventListener('gattserverdisconnected', () => this.onClose());
    const server = await this.device.gatt.connect();
    const svc = await server.getPrimaryService(BLE_SERVICE);
    this.rx = await svc.getCharacteristic(BLE_RX);
    this.tx = await svc.getCharacteristic(BLE_TX);
    this.tx.addEventListener('characteristicvaluechanged', (e) => {
      const v = e.target.value;
      this.onData(new Uint8Array(v.buffer, v.byteOffset, v.byteLength).slice());
    });
    await this.tx.startNotifications();
  }

  write(bytes) {
    // Writes with response may be long (the browser splits them), so 512 bytes at a time is safe.
    this.queue = this.queue.then(async () => {
      for (let o = 0; o < bytes.length; o += 512) await this.rx.writeValueWithResponse(bytes.slice(o, o + 512));
    });
    return this.queue;
  }

  close() {
    try { this.device.gatt.disconnect(); } catch { /* already gone */ }
  }
}

class Usb {
  constructor(device) {
    this.device = device;
    this.id = `usb:${device.serialNumber || 'talisman'}`;
    this.label = device.productName || 'Talisman';
    this.onData = () => {};
    this.onClose = () => {};
    this.open_ = false;
  }

  async open() {
    await this.device.open();
    if (!this.device.configuration) await this.device.selectConfiguration(1);
    await this.device.claimInterface(USB_INTERFACE);
    this.open_ = true;
    this.onDisconnect = (e) => { if (e.device === this.device) this.ended(); };
    navigator.usb.addEventListener('disconnect', this.onDisconnect);
    this.readLoop();
  }

  async readLoop() {
    while (this.open_) {
      try {
        const r = await this.device.transferIn(USB_EP, 512);
        if (r.data && r.data.byteLength) this.onData(new Uint8Array(r.data.buffer, r.data.byteOffset, r.data.byteLength).slice());
      } catch {
        this.ended();
        return;
      }
    }
  }

  ended() {
    if (!this.open_) return;
    this.open_ = false;
    navigator.usb.removeEventListener('disconnect', this.onDisconnect);
    this.onClose();
  }

  async write(bytes) {
    await this.device.transferOut(USB_EP, bytes);
  }

  close() {
    const was = this.open_;
    this.open_ = false;
    if (was) navigator.usb.removeEventListener('disconnect', this.onDisconnect);
    this.device.close().catch(() => {});
  }
}

export async function pickBluetooth() {
  const device = await navigator.bluetooth.requestDevice({ filters: [{ services: [BLE_SERVICE] }] });
  const t = new Bluetooth(device);
  await t.open();
  return t;
}

export async function pickUsb() {
  const device = await navigator.usb.requestDevice({ filters: [USB_IDS] });
  const t = new Usb(device);
  await t.open();
  return t;
}

const isTalisman = (d) => d.vendorId === USB_IDS.vendorId && d.productId === USB_IDS.productId;

// A plugged-in stick this site was already allowed to use over USB (no picker needed), or null.
export async function findKnownUsb() {
  if (!hasUsb()) return null;
  return (await navigator.usb.getDevices()).find(isTalisman) || null;
}

export async function openKnownUsb(device) {
  const t = new Usb(device);
  await t.open();
  return t;
}

// Calls cb() whenever an allowed Talisman is plugged in or unplugged. Returns a function that stops it.
export function watchUsb(cb) {
  if (!hasUsb()) return () => {};
  const f = (e) => { if (isTalisman(e.device)) cb(); };
  navigator.usb.addEventListener('connect', f);
  navigator.usb.addEventListener('disconnect', f);
  return () => { navigator.usb.removeEventListener('connect', f); navigator.usb.removeEventListener('disconnect', f); };
}

// false when this computer or phone has no Bluetooth, or it is turned off.
export async function bluetoothAvailable() {
  if (!hasBluetooth()) return false;
  try { return navigator.bluetooth.getAvailability ? await navigator.bluetooth.getAvailability() : true; } catch { return true; }
}
