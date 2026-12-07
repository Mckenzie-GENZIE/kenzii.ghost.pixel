import { SALT_LEN, IV_LEN, TAG_LEN, rand } from "./crypto.js";

export const SALT_BITS = SALT_LEN * 8;
const LEN_BITS = 32;

export function capacityBytes(slots) {
  return Math.max(0, Math.floor((slots - LEN_BITS) / 8));
}

function slotIndex(slot) {
  return Math.floor(slot / 3) * 4 + (slot % 3);
}

export function layouts(data) {
  const total = Math.max(0, Math.floor(data.length / 4) * 3 - SALT_BITS);
  const half = Math.floor(total / 2);
  return [
    { offset: SALT_BITS, size: total },
    { offset: SALT_BITS, size: half },
    { offset: SALT_BITS + half, size: half }
  ];
}

function setBit(data, idx, bit, dir) {
  let v = data[idx];
  if ((v & 1) === bit) return;
  if (v === 0) v = 1;
  else if (v === 255) v = 254;
  else v += dir ? 1 : -1;
  data[idx] = v;
}

function makePerm(seed, size) {
  let bits = 2;
  while ((1 << bits) < size) bits++;
  if (bits & 1) bits++;
  const h = bits >> 1;
  const m = (1 << h) - 1;
  const dv = new DataView(seed.buffer, seed.byteOffset, seed.byteLength);
  const keys = [];
  for (let i = 0; i < 8; i++) keys.push(dv.getUint32(i * 4));
  const F = (r, k) => {
    let x = Math.imul(r ^ k, 0x9e3779b1);
    x ^= x >>> 15;
    x = Math.imul(x, 0x85ebca6b);
    x ^= x >>> 13;
    x = Math.imul(x, 0xc2b2ae35);
    x ^= x >>> 16;
    return x & m;
  };
  return i => {
    let x = i;
    do {
      let l = x >>> h;
      let r = x & m;
      for (let k = 0; k < 8; k++) {
        const t = l ^ F(r, keys[k]);
        l = r;
        r = t;
      }
      x = ((l << h) | r) >>> 0;
    } while (x >= size);
    return x;
  };
}

export function writeSalt(data, salt) {
  const r = rand(SALT_BITS >> 2);
  for (let i = 0; i < SALT_BITS; i++) {
    const bit = (salt[i >> 3] >> (7 - (i & 7))) & 1;
    const dir = (r[i >> 2] >> (i & 3)) & 1;
    setBit(data, slotIndex(i), bit, dir);
  }
}

export function readSalt(data) {
  if (Math.floor(data.length / 4) * 3 < SALT_BITS + 64) return null;
  const out = new Uint8Array(SALT_LEN);
  for (let i = 0; i < SALT_BITS; i++) {
    out[i >> 3] |= (data[slotIndex(i)] & 1) << (7 - (i & 7));
  }
  return out;
}

export function embedVolume(data, layout, seed, mask, body, fill = false) {
  const stream = new Uint8Array(4 + body.length);
  new DataView(stream.buffer).setUint32(0, body.length);
  for (let i = 0; i < 4; i++) stream[i] ^= mask[i];
  stream.set(body, 4);

  const nbits = stream.length * 8;
  if (nbits > layout.size) throw new Error("Payload does not fit in this volume.");

  const perm = makePerm(seed, layout.size);
  const total = fill ? layout.size : nbits;
  const rnd = rand(Math.ceil(total / 4));

  for (let i = 0; i < total; i++) {
    const r = rnd[i >> 2] >> ((i & 3) * 2);
    const bit = i < nbits ? (stream[i >> 3] >> (7 - (i & 7))) & 1 : r & 1;
    const dir = (r >> 1) & 1;
    setBit(data, slotIndex(layout.offset + perm(i)), bit, dir);
  }
  stream.fill(0);
}

export function extractVolume(data, layout, seed, mask) {
  if (layout.size < LEN_BITS) return null;
  const perm = makePerm(seed, layout.size);
  const read = i => data[slotIndex(layout.offset + perm(i))] & 1;

  const head = new Uint8Array(4);
  for (let i = 0; i < LEN_BITS; i++) head[i >> 3] |= read(i) << (7 - (i & 7));
  for (let i = 0; i < 4; i++) head[i] ^= mask[i];
  const len = new DataView(head.buffer).getUint32(0);

  if (len < IV_LEN + TAG_LEN || len > capacityBytes(layout.size)) return null;

  const body = new Uint8Array(len);
  for (let i = 0; i < len * 8; i++) {
    body[i >> 3] |= read(LEN_BITS + i) << (7 - (i & 7));
  }
  return body;
}
