import { rand, compress, decompress } from "./crypto.js";

const te = new TextEncoder();
const td = new TextDecoder();
const VERSION = 2;
const HEADER = 10;
const BLOCK = 256;

export async function pack(kind, name, data) {
  const nameBytes = te.encode(name || "").slice(0, 200);
  const body = await compress(data);
  const used = HEADER + nameBytes.length + body.length;
  const total = Math.ceil((used + 1) / BLOCK) * BLOCK;
  const out = rand(total);
  const dv = new DataView(out.buffer);
  out[0] = 0x47;
  out[1] = 0x50;
  out[2] = VERSION;
  out[3] = kind;
  dv.setUint16(4, nameBytes.length);
  dv.setUint32(6, body.length);
  out.set(nameBytes, HEADER);
  out.set(body, HEADER + nameBytes.length);
  return out;
}

export async function unpack(bytes) {
  if (bytes.length < HEADER || bytes[0] !== 0x47 || bytes[1] !== 0x50 || bytes[2] !== VERSION) {
    throw new Error("Bad payload");
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kind = bytes[3];
  const nameLen = dv.getUint16(4);
  const bodyLen = dv.getUint32(6);
  if (HEADER + nameLen + bodyLen > bytes.length) throw new Error("Bad payload");
  const name = td.decode(bytes.slice(HEADER, HEADER + nameLen));
  const body = bytes.slice(HEADER + nameLen, HEADER + nameLen + bodyLen);
  const data = await decompress(body);
  return { kind, name, data };
}
