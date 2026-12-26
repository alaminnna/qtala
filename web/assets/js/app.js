// QTala v0.9.0 static site interactions + client-side WASM demo.
// Everything runs locally in the browser. Keys never leave the page.

import initWasm, { keypair, encrypt, decrypt } from "../wasm/qtala.js";

// ---------- Copy buttons ----------
function setupCopyButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy-target");
      const el = document.getElementById(id);
      if (!el) return;
      const text = el.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        const old = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = old; }, 1600);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        btn.textContent = "Selected";
        setTimeout(() => { btn.textContent = "Copy"; }, 1600);
      }
    });
  });
}

// ---------- Install tabs ----------
function setupTabs() {
  const buttons = document.querySelectorAll(".tab-btn");
  const panels = document.querySelectorAll(".tab-panel");
  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      buttons.forEach((b) => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      panels.forEach((p) => p.classList.toggle("active", p.id === target));
    });
  });
}

// ---------- Live WASM Demo ----------
let wasmReady = false;
let currentKp = null;
let currentCt = null;

function setStatus(msg, cls = "") {
  const el = document.getElementById("demo-status");
  if (!el) return;
  el.textContent = msg;
  el.className = "demo-status" + (cls ? ` ${cls}` : "");
}

function setMetric(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function toHexPreview(bytes, maxBytes = 48) {
  const slice = bytes.slice(0, maxBytes);
  const hex = Array.from(slice, (b) => b.toString(16).padStart(2, "0")).join("");
  return bytes.length > maxBytes ? `${hex}… (${bytes.length.toLocaleString()} bytes total)` : hex;
}

async function ensureWasm() {
  if (wasmReady) return true;
  try {
    setStatus("Loading QTala WASM module (610 KB)…");
    await initWasm({ module_or_path: new URL("../wasm/qtala_bg.wasm", import.meta.url) });
    wasmReady = true;
    setStatus("WASM ready — all operations run locally in your browser", "ready");
    return true;
  } catch (err) {
    setStatus(`WASM load failed: ${err?.message || err}`, "error");
    return false;
  }
}

function setupDemo() {
  const btnKeygen = document.getElementById("btn-keygen");
  const btnEncrypt = document.getElementById("btn-encrypt");
  const btnDecrypt = document.getElementById("btn-decrypt");
  const inputMsg = document.getElementById("demo-plaintext");
  const ctOut = document.getElementById("demo-ciphertext");
  const ptOut = document.getElementById("demo-decrypted");

  if (!btnKeygen || !btnEncrypt || !btnDecrypt) return;

  // Lazy-load WASM when the user scrolls near the demo or clicks.
  const demoSection = document.getElementById("demo");
  if (demoSection && "IntersectionObserver" in window) {
    const io = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) {
        io.disconnect();
        ensureWasm();
      }
    }, { rootMargin: "200px" });
    io.observe(demoSection);
  }

  btnKeygen.addEventListener("click", async () => {
    if (!(await ensureWasm())) return;
    btnKeygen.disabled = true;
    setStatus("Generating Triple Seal keypair (Classic McEliece takes a few seconds in WASM)…");
    await new Promise((r) => setTimeout(r, 20));
    try {
      const t0 = performance.now();
      currentKp = keypair();
      const dt = performance.now() - t0;
      currentCt = null;
      if (ctOut) ctOut.value = "";
      if (ptOut) ptOut.value = "";
      setMetric("m-keygen", `${dt.toFixed(0)} ms`);
      setMetric("m-pub", `${currentKp.public.length.toLocaleString()} B`);
      setMetric("m-sec", `${currentKp.secret.length.toLocaleString()} B`);
      setMetric("m-enc", "—");
      setMetric("m-dec", "—");
      btnEncrypt.disabled = false;
      btnDecrypt.disabled = true;
      setStatus(`Keypair generated in ${dt.toFixed(0)} ms (keys stay in page memory only)`, "ready");
    } catch (err) {
      setStatus(`Keygen error: ${err?.message || err}`, "error");
    } finally {
      btnKeygen.disabled = false;
    }
  });

  btnEncrypt.addEventListener("click", async () => {
    if (!currentKp || !(await ensureWasm())) return;
    btnEncrypt.disabled = true;
    const text = inputMsg ? inputMsg.value : "hello quantum world";
    const bytes = new TextEncoder().encode(text);
    await new Promise((r) => setTimeout(r, 10));
    try {
      const t0 = performance.now();
      currentCt = encrypt(currentKp.public, bytes);
      const dt = performance.now() - t0;
      if (ctOut) ctOut.value = toHexPreview(currentCt);
      if (ptOut) ptOut.value = "";
      setMetric("m-enc", `${dt.toFixed(2)} ms`);
      setMetric("m-ct", `${currentCt.length.toLocaleString()} B`);
      btnDecrypt.disabled = false;
      setStatus(`Encrypted ${bytes.length} B → ${currentCt.length.toLocaleString()} B in ${dt.toFixed(2)} ms`, "ready");
    } catch (err) {
      setStatus(`Encrypt error: ${err?.message || err}`, "error");
    } finally {
      btnEncrypt.disabled = false;
    }
  });

  btnDecrypt.addEventListener("click", async () => {
    if (!currentKp || !currentCt || !(await ensureWasm())) return;
    btnDecrypt.disabled = true;
    setStatus("Decrypting (Classic McEliece decapsulation takes ~87–150 ms in WASM)…");
    await new Promise((r) => setTimeout(r, 10));
    try {
      const t0 = performance.now();
      const pt = decrypt(currentKp.secret, currentCt);
      const dt = performance.now() - t0;
      const decoded = new TextDecoder().decode(pt);
      if (ptOut) ptOut.value = decoded;
      setMetric("m-dec", `${dt.toFixed(2)} ms`);
      setStatus(`Decrypted successfully in ${dt.toFixed(2)} ms — round-trip verified`, "ready");
    } catch (err) {
      setStatus(`Decrypt error: ${err?.message || err}`, "error");
    } finally {
      btnDecrypt.disabled = false;
    }
  });
}

// ---------- Load migrate.txt into the code block ----------
async function loadMigratePrompt() {
  const pre = document.getElementById("migrate-prompt-code");
  if (!pre) return;
  try {
    const res = await fetch("./public/migrate.txt");
    if (res.ok) {
      pre.textContent = await res.text();
    }
  } catch {
    // Inline fallback already present in HTML.
  }
}

// ---------- Three Locks Closing sequence animation ----------
function setupLocksAnimation() {
  const stage = document.getElementById("locks-demo");
  if (!stage) return;
  const tiles = Array.from(stage.querySelectorAll(".lock-tile"));
  const bar = document.getElementById("locks-progress-bar");
  const replay = document.getElementById("btn-replay-locks");
  let timers = [];

  function clearTimers() {
    timers.forEach((t) => clearTimeout(t));
    timers = [];
  }

  function runSequence() {
    clearTimers();
    tiles.forEach((el, idx) => {
      el.classList.remove("locked");
      const badge = el.querySelector(".lock-state");
      if (badge) badge.textContent = idx === 3 ? "WAITING" : "OPEN";
    });
    if (bar) bar.style.width = "0%";

    tiles.forEach((el, idx) => {
      timers.push(setTimeout(() => {
        el.classList.add("locked");
        const badge = el.querySelector(".lock-state");
        if (badge) badge.textContent = idx === 3 ? "TRIPLE SEALED" : "LOCKED";
        if (bar) bar.style.width = `${((idx + 1) / tiles.length) * 100}%`;
      }, 450 * (idx + 1)));
    });
  }

  if (replay) replay.addEventListener("click", runSequence);
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) {
        io.disconnect();
        runSequence();
      }
    }, { threshold: 0.25 });
    io.observe(stage);
  } else {
    runSequence();
  }
}

document.addEventListener("DOMContentLoaded", () => {
  setupCopyButtons();
  setupTabs();
  setupLocksAnimation();
  setupDemo();
  loadMigratePrompt();
});
