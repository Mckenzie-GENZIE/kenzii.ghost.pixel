const enc = new TextEncoder();

export const SALT_LEN = 32;
export const IV_LEN = 12;
export const TAG_LEN = 16;
export const ITERATIONS = 1500000;
const CONTEXT = enc.encode("GhostPixel/v2");

export function rand(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) {
    crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  }
  return out;
}

export function concat(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export async function keyfileDigest(file) {
  if (!file) return null;
  return new Uint8Array(await crypto.subtle.digest("SHA-512", await file.arrayBuffer()));
}

function joinSecret(password, kf) {
  const pw = enc.encode(password.normalize("NFKC"));
  const out = new Uint8Array(4 + pw.length + (kf ? kf.length : 0));
  new DataView(out.buffer).setUint32(0, pw.length);
  out.set(pw, 4);
  if (kf) out.set(kf, 4 + pw.length);
  pw.fill(0);
  return out;
}

export async function derive(password, kf, salt) {
  const secret = joinSecret(password, kf);
  const base = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveBits"]);
  const master = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: ITERATIONS, hash: "SHA-512" },
      base,
      512
    )
  );
  secret.fill(0);

  const hk = await crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits"]);
  const expand = async (label, bytes) =>
    new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-512", salt, info: enc.encode("GhostPixel/v2/" + label) },
        hk,
        bytes * 8
      )
    );

  const keyBytes = await expand("aes-256-gcm", 32);
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt", "decrypt"]);
  const seed = await expand("scatter-seed", 32);
  const mask = await expand("length-mask", 4);
  keyBytes.fill(0);
  master.fill(0);
  return { key, seed, mask };
}

export async function encrypt(plain, key, salt) {
  const iv = rand(IV_LEN);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128, additionalData: concat(CONTEXT, salt) },
      key,
      plain
    )
  );
  return concat(iv, ct);
}

export async function decrypt(body, key, salt) {
  const iv = body.slice(0, IV_LEN);
  const ct = body.slice(IV_LEN);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128, additionalData: concat(CONTEXT, salt) },
      key,
      ct
    )
  );
}

async function pipe(bytes, transform) {
  const stream = new Blob([bytes]).stream().pipeThrough(transform);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export function compress(bytes) {
  return pipe(bytes, new CompressionStream("deflate"));
}

export function decompress(bytes) {
  return pipe(bytes, new DecompressionStream("deflate"));
}
