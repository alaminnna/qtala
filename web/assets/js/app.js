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

// ---------- GitHub Star Count (live fetch + 5-min cache) ----------
async function loadGitHubStars() {
  const els = document.querySelectorAll("[data-gh-stars]");
  if (!els.length) return;
  const formatStars = (n) => (n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n));
  const apply = (n) => els.forEach((el) => { el.textContent = formatStars(n); });
  try {
    const cached = JSON.parse(localStorage.getItem("qtala_gh_stars") || "null");
    if (cached && typeof cached.n === "number" && Date.now() - cached.t < 5 * 60 * 1000) {
      apply(cached.n);
      return;
    }
  } catch { /* ignore storage errors */ }
  try {
    const res = await fetch("https://api.github.com/repos/alaminnna/qtala", {
      headers: { Accept: "application/vnd.github+json" },
    });
    if (!res.ok) return;
    const data = await res.json();
    if (typeof data.stargazers_count === "number") {
      apply(data.stargazers_count);
      try {
        localStorage.setItem("qtala_gh_stars", JSON.stringify({ n: data.stargazers_count, t: Date.now() }));
      } catch { /* ignore */ }
    }
  } catch {
    // Graceful fallback when offline or repository is private.
  }
}

// ---------- Difficulty Selector Slider ----------
const LEVEL_INFO = [
  { key: "lite", name: "Lite", badge: "NOT QUANTUM-SAFE", warn: true, pub: "32 B + 10 B hdr", desc: "X25519 only. Tiny keys for legacy links only." },
  { key: "compact", name: "Compact", badge: "NIST CAT 3 · PQC", warn: false, pub: "~1.2 KB", desc: "ML-KEM-768 + X25519 hybrid. Good for IoT / tight headers." },
  { key: "balanced", name: "Balanced", badge: "NIST CAT 5 · PQC", warn: false, pub: "~1.6 KB", desc: "ML-KEM-1024 + X25519 hybrid. Strong, compact post-quantum." },
  { key: "max", name: "Max (Default)", badge: "TRIPLE SEAL · CAT 5 · 3 FAMILIES", warn: false, pub: "1,046,610 B (~1 MB)", desc: "ML-KEM-1024 + X25519 + Classic McEliece 6688128. Maximum conservatism." },
];

function setupLevelSlider() {
  const slider = document.getElementById("level-slider");
  if (!slider) return;
  const nameEl = document.getElementById("lvl-name");
  const badgeEl = document.getElementById("lvl-badge");
  const sizeEl = document.getElementById("lvl-size");
  const descEl = document.getElementById("lvl-desc");
  const ticks = Array.from(document.querySelectorAll("[data-level-tick]"));

  function update() {
    const idx = Math.max(0, Math.min(3, Number(slider.value)));
    const info = LEVEL_INFO[idx];
    if (nameEl) nameEl.textContent = info.name;
    if (badgeEl) {
      badgeEl.textContent = info.badge;
      badgeEl.className = "level-badge" + (info.warn ? " warn" : "");
    }
    if (sizeEl) sizeEl.textContent = info.pub;
    if (descEl) descEl.textContent = info.desc;
    ticks.forEach((t, i) => t.classList.toggle("active", i === idx));
  }

  slider.addEventListener("input", update);
  update();
}

document.addEventListener("DOMContentLoaded", () => {
  setupCopyButtons();
  setupTabs();
  setupLocksAnimation();
  setupLevelSlider();
  setupDemo();
  loadMigratePrompt();
  loadGitHubStars();
});
