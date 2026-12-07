import { rand, derive, encrypt, decrypt, keyfileDigest, SALT_LEN, IV_LEN, TAG_LEN } from "./crypto.js";
import { SALT_BITS, layouts, capacityBytes, writeSalt, readSalt, embedVolume, extractVolume } from "./stego.js";
import { pack, unpack } from "./payload.js";
import { loadImage, imageDataToBlob, estimateStrength, generatePassword, formatBytes, sha256Hex, equalBytes, randomName, tick } from "./utils.js";

const $ = s => document.querySelector(s);
const te = new TextEncoder();
const td = new TextDecoder();
const state = { cover: null, dec: null, secretFile: null, outUrl: null, fileUrl: null };
const IDLE_MS = 300000;
const AUTOCLEAR_MS = 60000;
let clearTimer;

function setStatus(el, text, kind = "") {
  el.textContent = text;
  el.className = "status " + kind;
}

function wireDrop(zone, input) {
  ["dragenter", "dragover"].forEach(ev =>
    zone.addEventListener(ev, e => { e.preventDefault(); zone.classList.add("over"); })
  );
  ["dragleave", "drop"].forEach(ev =>
    zone.addEventListener(ev, e => { e.preventDefault(); zone.classList.remove("over"); })
  );
  zone.addEventListener("drop", e => {
    if (e.dataTransfer.files.length) {
      input.files = e.dataTransfer.files;
      input.dispatchEvent(new Event("change"));
    }
  });
}

function showPreview(img, file) {
  if (img.dataset.url) URL.revokeObjectURL(img.dataset.url);
  const url = URL.createObjectURL(file);
  img.dataset.url = url;
  img.src = url;
  img.hidden = false;
}

function clearPreview(img) {
  if (img.dataset.url) URL.revokeObjectURL(img.dataset.url);
  delete img.dataset.url;
  img.removeAttribute("src");
  img.hidden = true;
}

function revoke(key) {
  if (state[key]) URL.revokeObjectURL(state[key]);
  state[key] = null;
}

function safeName(name) {
  return (name || "").replace(/[\\/:*?"<>|\u0000-\u001f]/g, "_").slice(0, 100) || "secret.bin";
}

function volumeSize() {
  if (!state.cover) return 0;
  const total = state.cover.width * state.cover.height * 3 - SALT_BITS;
  return $("#useDecoy").checked ? Math.floor(total / 2) : total;
}

function secretSize() {
  if ($("#kindFile").checked) return state.secretFile ? state.secretFile.size : 0;
  return te.encode($("#message").value).length;
}

function updateCapacity() {
  const fill = $("#capFill");
  const label = $("#capLabel");
  const rate = $("#rateLabel");
  if (!state.cover) {
    fill.style.width = "0%";
    label.textContent = "Capacity: load an image";
    rate.textContent = "";
    return;
  }
  const raw = capacityBytes(volumeSize());
  const cap = Math.max(0, raw - IV_LEN - TAG_LEN - 10 - 255);
  const used = secretSize();
  const pct = cap ? Math.min(100, (used / cap) * 100) : 100;
  fill.style.width = pct + "%";
  fill.style.background = used > cap ? "#ff5c6c" : pct > 80 ? "#ffb454" : "#38e1a0";
  label.textContent = `${formatBytes(used)} of ${formatBytes(cap)} usable (measured before compression)`;
  const bpc = (used * 8) / (state.cover.width * state.cover.height * 3);
  rate.textContent = `Embedding rate: ${(bpc * 100).toFixed(3)}% of pixel channels. Lower is harder to detect.`;
}

function updateStrength() {
  const s = estimateStrength($("#encPw").value);
  const fill = $("#strFill");
  fill.style.width = s.pct + "%";
  fill.style.background = s.color;
  $("#strLabel").textContent = s.label ? `${s.label} (~${s.bits} bits)` : "";
}

function wipe(message) {
  clearTimeout(clearTimer);
  document.querySelectorAll("textarea, input[type=password], input[type=text], input[type=file]").forEach(i => {
    i.value = "";
  });
  ["encPw", "encPw2", "decPw", "decoyPw"].forEach(id => { document.getElementById(id).type = "password"; });
  document.querySelectorAll("[data-toggle]").forEach(b => { b.textContent = "Show"; });
  state.cover = null;
  state.dec = null;
  state.secretFile = null;
  revoke("outUrl");
  revoke("fileUrl");
  clearPreview($("#encPreview"));
  clearPreview($("#decPreview"));
  clearPreview($("#encOut"));
  $("#encResult").hidden = true;
  $("#decResult").hidden = true;
  $("#encInfo").textContent = "";
  $("#decInfo").textContent = "";
  updateCapacity();
  updateStrength();
  setStatus($("#encStatus"), message || "");
  setStatus($("#decStatus"), message || "");
}

let idleTimer;
function armIdle() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => wipe("Wiped after inactivity."), IDLE_MS);
}
["pointerdown", "keydown", "input", "change"].forEach(ev => document.addEventListener(ev, armIdle, true));
armIdle();

$("#wipe").addEventListener("click", () => wipe("Everything wiped."));
window.addEventListener("pagehide", () => wipe());

let lastEsc = 0;
document.addEventListener("keydown", e => {
  if (e.key !== "Escape") return;
  const now = Date.now();
  if (now - lastEsc < 600) wipe("PANIC WIPE: everything cleared.");
  lastEsc = now;
});

document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".panel").forEach(p => (p.hidden = p.id !== btn.dataset.tab));
  });
});

document.querySelectorAll("[data-toggle]").forEach(btn => {
  btn.addEventListener("click", () => {
    const input = document.getElementById(btn.dataset.toggle);
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.textContent = show ? "Hide" : "Show";
  });
});

document.querySelectorAll('input[name="kind"]').forEach(r => {
  r.addEventListener("change", () => {
    const asFile = $("#kindFile").checked;
    $("#textBox").hidden = asFile;
    $("#fileBox").hidden = !asFile;
    updateCapacity();
  });
});

$("#useDecoy").addEventListener("change", () => {
  $("#decoyBox").hidden = !$("#useDecoy").checked;
  updateCapacity();
});

wireDrop($("#encDrop"), $("#encFile"));
wireDrop($("#decDrop"), $("#decFile"));

$("#encFile").addEventListener("change", async e => {
  const file = e.target.files[0];
  if (!file) return;
  setStatus($("#encStatus"), "Loading image...", "busy");
  try {
    const img = await loadImage(file);
    state.cover = img;
    showPreview($("#encPreview"), file);
    $("#encInfo").textContent = `${file.name} — ${img.width}×${img.height}px`;
    $("#encResult").hidden = true;
    setStatus($("#encStatus"), "");
    updateCapacity();
  } catch (err) {
    state.cover = null;
    setStatus($("#encStatus"), err.message || "Could not read this image.", "err");
    updateCapacity();
  }
});

$("#decFile").addEventListener("change", async e => {
  const file = e.target.files[0];
  if (!file) return;
  setStatus($("#decStatus"), "Loading image...", "busy");
  try {
    const img = await loadImage(file);
    state.dec = img;
    showPreview($("#decPreview"), file);
    $("#decInfo").textContent = `${file.name} — ${img.width}×${img.height}px`;
    $("#decResult").hidden = true;
    setStatus($("#decStatus"), "");
  } catch (err) {
    state.dec = null;
    setStatus($("#decStatus"), err.message || "Could not read this image.", "err");
  }
});

$("#secretFile").addEventListener("change", e => {
  state.secretFile = e.target.files[0] || null;
  updateCapacity();
});

$("#message").addEventListener("input", updateCapacity);
$("#encPw").addEventListener("input", updateStrength);

$("#genPw").addEventListener("click", () => {
  const pw = generatePassword();
  $("#encPw").value = pw;
  $("#encPw2").value = pw;
  $("#encPw").type = "text";
  document.querySelector('[data-toggle="encPw"]').textContent = "Hide";
  updateStrength();
});

async function buildPayload() {
  if ($("#kindFile").checked) {
    const f = state.secretFile;
    return pack(1, f.name, new Uint8Array(await f.arrayBuffer()));
  }
  return pack(0, "", te.encode($("#message").value));
}

$("#encBtn").addEventListener("click", async () => {
  const btn = $("#encBtn");
  const status = $("#encStatus");
  const decoyOn = $("#useDecoy").checked;
  const asFile = $("#kindFile").checked;
  const fill = $("#fillNoise").checked;
  const pw = $("#encPw").value;
  const dpw = $("#decoyPw").value;
  const dmsg = $("#decoyMsg").value;

  try {
    if (!state.cover) throw new Error("Choose a cover image first.");
    if (asFile && !state.secretFile) throw new Error("Choose a file to hide.");
    if (!asFile && !$("#message").value) throw new Error("Enter a secret message.");
    if (pw.length < 10) throw new Error("Password must be at least 10 characters.");
    if (pw !== $("#encPw2").value) throw new Error("Passwords do not match.");
    if (decoyOn) {
      if (!dmsg) throw new Error("Enter a decoy message.");
      if (dpw.length < 10) throw new Error("Decoy password must be at least 10 characters.");
      if (dpw === pw) throw new Error("Decoy password must differ from the real password.");
    }

    btn.disabled = true;
    $("#encResult").hidden = true;
    setStatus(status, "Compressing and padding...", "busy");
    await tick();

    const kf = await keyfileDigest($("#encKey").files[0]);
    const salt = rand(SALT_LEN);
    const L = layouts(state.cover.imageData.data);
    const jobs = [];

    const packed = await buildPayload();
    setStatus(status, "Deriving key (PBKDF2-SHA512 + HKDF)...", "busy");
    await tick();
    const real = await derive(pw, kf, salt);
    jobs.push({ keys: real, body: await encrypt(packed, real.key, salt), layout: decoyOn ? L[1] : L[0], name: "secret" });
    packed.fill(0);

    if (decoyOn) {
      setStatus(status, "Deriving decoy key...", "busy");
      await tick();
      const dk = await derive(dpw, null, salt);
      const dpacked = await pack(0, "", te.encode(dmsg));
      jobs.push({ keys: dk, body: await encrypt(dpacked, dk.key, salt), layout: L[2], name: "decoy" });
    }

    for (const j of jobs) {
      if (j.body.length > capacityBytes(j.layout.size)) {
        throw new Error(`The ${j.name} is too large for this image. Use a bigger image or less data.`);
      }
    }

    setStatus(status, fill ? "Embedding with full noise fill..." : "Embedding...", "busy");
    await tick();
    const { width, height } = state.cover;
    const copy = new Uint8ClampedArray(state.cover.imageData.data);
    writeSalt(copy, salt);
    for (const j of jobs) embedVolume(copy, j.layout, j.keys.seed, j.keys.mask, j.body, fill);

    const blob = await imageDataToBlob(copy, width, height);

    setStatus(status, "Verifying output...", "busy");
    await tick();
    const check = await loadImage(blob);
    const checkSalt = readSalt(check.imageData.data);
    if (!checkSalt || !equalBytes(checkSalt, salt)) {
      throw new Error("Verification failed. This browser altered the pixels. Try another browser.");
    }
    for (const j of jobs) {
      const got = extractVolume(check.imageData.data, j.layout, j.keys.seed, j.keys.mask);
      if (!got || !equalBytes(got, j.body)) {
        throw new Error("Verification failed. This browser altered the pixels. Try another browser.");
      }
    }

    const hash = await sha256Hex(blob);
    revoke("outUrl");
    state.outUrl = URL.createObjectURL(blob);
    $("#encOut").src = state.outUrl;
    $("#encOut").hidden = false;
    const link = $("#encDownload");
    link.href = state.outUrl;
    link.download = randomName();
    $("#encHash").textContent = hash.match(/.{1,8}/g).join(" ");
    $("#encResult").hidden = false;
    setStatus(status, "Done. Encrypted, hidden and verified.", "ok");
  } catch (err) {
    setStatus(status, err.message || "Encoding failed.", "err");
  } finally {
    btn.disabled = false;
  }
});

$("#decBtn").addEventListener("click", async () => {
  const btn = $("#decBtn");
  const status = $("#decStatus");
  const pw = $("#decPw").value;

  try {
    if (!state.dec) throw new Error("Choose an image first.");
    if (!pw) throw new Error("Enter the password.");

    btn.disabled = true;
    $("#decResult").hidden = true;
    revoke("fileUrl");
    clearTimeout(clearTimer);

    const data = state.dec.imageData.data;
    const salt = readSalt(data);
    if (!salt) throw new Error("Image is too small to contain a secret.");

    setStatus(status, "Deriving key (PBKDF2-SHA512 + HKDF)...", "busy");
    await tick();
    const kf = await keyfileDigest($("#decKey").files[0]);
    const { key, seed, mask } = await derive(pw, kf, salt);

    setStatus(status, "Searching and decrypting...", "busy");
    await tick();
    let result = null;
    for (const layout of layouts(data)) {
      const body = extractVolume(data, layout, seed, mask);
      if (!body) continue;
      try {
        result = await unpack(await decrypt(body, key, salt));
        break;
      } catch {
        result = null;
      }
    }

    if (!result) {
      throw new Error("Nothing could be decrypted. Wrong password or keyfile, no hidden data, or the image was altered or recompressed.");
    }

    if (result.kind === 1) {
      const name = safeName(result.name);
      state.fileUrl = URL.createObjectURL(new Blob([result.data], { type: "application/octet-stream" }));
      const link = $("#decFileLink");
      link.href = state.fileUrl;
      link.download = name;
      $("#decFileInfo").textContent = `Hidden file: ${name} (${formatBytes(result.data.length)})`;
      $("#decTextBox").hidden = true;
      $("#decFileBox").hidden = false;
    } else {
      $("#decText").value = td.decode(result.data);
      $("#decTextBox").hidden = false;
      $("#decFileBox").hidden = true;
      clearTimer = setTimeout(() => {
        $("#decText").value = "";
        $("#decResult").hidden = true;
        setStatus($("#decStatus"), "Revealed text auto-cleared.");
      }, AUTOCLEAR_MS);
    }
    $("#decResult").hidden = false;
    setStatus(status, "Decrypted.", "ok");
  } catch (err) {
    setStatus(status, err.message || "Decoding failed.", "err");
  } finally {
    btn.disabled = false;
  }
});

$("#copyBtn").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#decText").value);
    setStatus($("#decStatus"), "Copied to clipboard.", "ok");
  } catch {
    $("#decText").select();
  }
});

$("#clearBtn").addEventListener("click", () => {
  clearTimeout(clearTimer);
  $("#decText").value = "";
  $("#decPw").value = "";
  $("#decKey").value = "";
  $("#decResult").hidden = true;
  revoke("fileUrl");
  setStatus($("#decStatus"), "");
});

(function loadDeveloperPhoto() {
  const img = $("#devPhoto");
  const fb = $("#devFallback");
  const names = ["developer.jpg", "developer.jpeg", "developer.png", "developer.webp"];
  const tryNext = i => {
    if (i >= names.length) return;
    const probe = new Image();
    probe.onload = () => { img.src = probe.src; img.hidden = false; fb.hidden = true; };
    probe.onerror = () => tryNext(i + 1);
    probe.src = "assets/" + names[i];
  };
  tryNext(0);
})();

updateCapacity();
updateStrength();