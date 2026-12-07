import { rand } from "./crypto.js";

const MAX_PIXELS = 64000000;

export const tick = () => new Promise(r => setTimeout(r, 0));

export async function loadImage(file) {
  let bitmap;
  try {
    bitmap = await createImageBitmap(file, {
      colorSpaceConversion: "none",
      premultiplyAlpha: "none"
    });
  } catch {
    bitmap = await createImageBitmap(file);
  }
  if (bitmap.width * bitmap.height > MAX_PIXELS) {
    bitmap.close();
    throw new Error("Image is too large.");
  }
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(bitmap, 0, 0);
  bitmap.close();
  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  return { imageData, width: canvas.width, height: canvas.height };
}

export function imageDataToBlob(data, width, height) {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  canvas.getContext("2d").putImageData(new ImageData(data, width, height), 0, 0);
  return new Promise((resolve, reject) => {
    canvas.toBlob(b => (b ? resolve(b) : reject(new Error("PNG export failed"))), "image/png");
  });
}

const COMMON = ["password", "passw0rd", "qwerty", "letmein", "welcome", "admin", "iloveyou", "unitech", "ghostpixel", "kenzii"];
const SEQ = /(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|wert|erty|asdf|zxcv)/i;

export function estimateStrength(pw) {
  if (!pw) return { bits: 0, pct: 0, label: "", color: "#8b98a7" };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  let bits = Math.min(pw.length, unique * 2) * Math.log2(pool || 1);
  if (/(.)\1{2,}/.test(pw)) bits -= 8;
  if (SEQ.test(pw)) bits -= 10;
  const low = pw.toLowerCase();
  if (COMMON.some(w => low.includes(w))) bits -= 25;
  bits = Math.max(0, Math.round(bits));
  const pct = Math.min(100, bits);
  if (bits < 45) return { bits, pct, label: "Weak", color: "#ff5c6c" };
  if (bits < 65) return { bits, pct, label: "Fair", color: "#ffb454" };
  if (bits < 90) return { bits, pct, label: "Strong", color: "#9be564" };
  return { bits, pct, label: "Excellent", color: "#38e1a0" };
}

export function generatePassword(length = 32) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
  const limit = Math.floor(256 / chars.length) * chars.length;
  let out = "";
  while (out.length < length) {
    for (const b of rand(length * 2)) {
      if (b < limit && out.length < length) out += chars[b % chars.length];
    }
  }
  return out;
}

export function formatBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  return (n / 1048576).toFixed(2) + " MB";
}

export async function sha256Hex(blob) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", await blob.arrayBuffer()));
  return [...d].map(b => b.toString(16).padStart(2, "0")).join("");
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function randomName() {
  return "IMG_" + [...rand(4)].map(b => b.toString(16).padStart(2, "0")).join("") + ".png";
}
