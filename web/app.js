"use strict";

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

let wasmReady = false;
async function initWasm() {
  const pill = document.getElementById("wasm-status");
  try {
    const go = new Go();
    const res = await WebAssembly.instantiateStreaming(fetch("maskid.wasm"), go.importObject);
    go.run(res.instance);
    wasmReady = true;
    pill.textContent = "Go Wasm Ready v" + window.maskidVersion();
    pill.className = "pill ok";
  } catch (err) {
    pill.textContent = "Wasm Error: " + err.message;
    pill.className = "pill bad";
  }
}

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
}

// Tabs
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach((b) => b.setAttribute("aria-selected", String(b === btn)));
    document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === "panel-" + target));
  });
});

// ---------------- TAB 1: MASKID ----------------
const canvas = document.getElementById("id-canvas");
const ctx = canvas.getContext("2d");
let loadedImg = null;
let redactions = []; // {x, y, w, h} in canvas pixel coords
let dragStart = null;
let dragCurrent = null;
let wmColor = "#ffffff";
let lastExportedBytes = null;

function drawSpecimenFallback() {
  ctx.fillStyle = "#08101f";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#93a4c3";
  ctx.font = "16px ui-sans-serif, sans-serif";
  ctx.textAlign = "center";
  ctx.fillText("Upload a JPEG/PNG ID or click 'Load Sample Specimen ID'", canvas.width / 2, canvas.height / 2);
}
drawSpecimenFallback();

function renderMaskCanvas() {
  if (!loadedImg) {
    drawSpecimenFallback();
    return;
  }
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(loadedImg, 0, 0, canvas.width, canvas.height);

  const mode = document.getElementById("redact-mode").value;
  for (const box of redactions) {
    applyRedaction(box, mode);
  }
  if (dragStart && dragCurrent) {
    const live = normalizeBox(dragStart, dragCurrent);
    ctx.save();
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2;
    ctx.setLineDash([6, 4]);
    ctx.strokeRect(live.x, live.y, live.w, live.h);
    ctx.restore();
  }

  // Diagonal repeating purpose watermark
  const recipient = document.getElementById("wm-recipient").value.trim() || "RECIPIENT";
  const purpose = document.getElementById("wm-purpose").value.trim() || "VERIFICATION ONLY";
  const opacity = Number(document.getElementById("wm-opacity").value) / 100;
  const angleDeg = Number(document.getElementById("wm-angle").value);
  const stamp = new Date().toISOString().slice(0, 10);
  const text = `${recipient.toUpperCase()} · ${purpose.toUpperCase()} · ${stamp}`;

  ctx.save();
  ctx.globalAlpha = opacity;
  ctx.fillStyle = wmColor;
  const fontSize = Math.max(14, Math.round(canvas.width / 38));
  ctx.font = `700 ${fontSize}px ui-monospace, Menlo, monospace`;
  ctx.translate(canvas.width / 2, canvas.height / 2);
  ctx.rotate((angleDeg * Math.PI) / 180);

  const stepX = Math.max(260, ctx.measureText(text).width + 70);
  const stepY = fontSize * 3.8;
  const diag = Math.hypot(canvas.width, canvas.height);
  for (let y = -diag; y <= diag; y += stepY) {
    for (let x = -diag; x <= diag; x += stepX) {
      ctx.fillText(text, x, y);
    }
  }
  ctx.restore();

  document.getElementById("redact-count").textContent = `${redactions.length} redaction${redactions.length === 1 ? "" : "s"}`;
}

function applyRedaction(box, mode) {
  if (box.w < 4 || box.h < 4) return;
  if (mode === "black") {
    ctx.fillStyle = "#04070e";
    ctx.fillRect(box.x, box.y, box.w, box.h);
  } else {
    // Deterministic pixelation block cipher-like visual blur (no recoverable smooth pixels)
    const block = 14;
    const x0 = Math.max(0, Math.floor(box.x));
    const y0 = Math.max(0, Math.floor(box.y));
    const bw = Math.min(canvas.width - x0, Math.ceil(box.w));
    const bh = Math.min(canvas.height - y0, Math.ceil(box.h));
    if (bw <= 0 || bh <= 0) return;
    const imgData = ctx.getImageData(x0, y0, bw, bh);
    const d = imgData.data;
    for (let py = 0; py < bh; py += block) {
      for (let px = 0; px < bw; px += block) {
        let r = 0, g = 0, b = 0, count = 0;
        for (let dy = 0; dy < block && py + dy < bh; dy++) {
          for (let dx = 0; dx < block && px + dx < bw; dx++) {
            const idx = ((py + dy) * bw + (px + dx)) * 4;
            r += d[idx]; g += d[idx + 1]; b += d[idx + 2]; count++;
          }
        }
        r = Math.round(r / count); g = Math.round(g / count); b = Math.round(b / count);
        for (let dy = 0; dy < block && py + dy < bh; dy++) {
          for (let dx = 0; dx < block && px + dx < bw; dx++) {
            const idx = ((py + dy) * bw + (px + dx)) * 4;
            d[idx] = r; d[idx + 1] = g; d[idx + 2] = b;
          }
        }
      }
    }
    ctx.putImageData(imgData, x0, y0);
  }
}

function normalizeBox(a, b) {
  return {
    x: Math.min(a.x, b.x),
    y: Math.min(a.y, b.y),
    w: Math.abs(b.x - a.x),
    h: Math.abs(b.y - a.y)
  };
}

function canvasPoint(ev) {
  const rect = canvas.getBoundingClientRect();
  return {
    x: ((ev.clientX - rect.left) / rect.width) * canvas.width,
    y: ((ev.clientY - rect.top) / rect.height) * canvas.height
  };
}

canvas.addEventListener("pointerdown", (ev) => {
  if (!loadedImg) return;
  canvas.setPointerCapture(ev.pointerId);
  dragStart = canvasPoint(ev);
  dragCurrent = dragStart;
});
canvas.addEventListener("pointermove", (ev) => {
  if (!dragStart) return;
  dragCurrent = canvasPoint(ev);
  renderMaskCanvas();
});
canvas.addEventListener("pointerup", () => {
  if (!dragStart || !dragCurrent) return;
  const box = normalizeBox(dragStart, dragCurrent);
  if (box.w >= 6 && box.h >= 6) redactions.push(box);
  dragStart = null;
  dragCurrent = null;
  renderMaskCanvas();
});

async function loadImageBytesIntoMaskID(rawBytes, label) {
  if (!wasmReady) return;
  const scrubRes = window.maskidScrubImage(new Uint8Array(rawBytes));
  const summaryEl = document.getElementById("id-scrub-box");

  let displayBytes = rawBytes;
  if (scrubRes.ok) {
    const rep = JSON.parse(scrubRes.report);
    displayBytes = scrubRes.data;
    summaryEl.innerHTML =
      `<strong style="color:#34d399">Go Wasm EXIF Scrub Verified (${esc(rep.format.toUpperCase())})</strong><br>` +
      `Stripped <strong>${rep.bytes_removed}</strong> metadata bytes (${rep.removed_segments.length} segment(s) · GPS: ${rep.has_gps ? "<span style='color:#f87171'>REMOVED</span>" : "None"})<br>` +
      `Clean SHA-256: <code>${esc(rep.cleaned_sha256.slice(0, 20))}…</code>`;
  } else {
    summaryEl.textContent = "Note: " + scrubRes.error;
  }

  const blob = new Blob([displayBytes], { type: displayBytes[0] === 0xff ? "image/jpeg" : "image/png" });
  const url = URL.createObjectURL(blob);
  const img = new Image();
  img.onload = () => {
    URL.revokeObjectURL(url);
    loadedImg = img;
    redactions = [];
    const maxW = 1200;
    const scale = img.naturalWidth > maxW ? maxW / img.naturalWidth : 1;
    canvas.width = Math.round(img.naturalWidth * scale);
    canvas.height = Math.round(img.naturalHeight * scale);
    document.getElementById("canvas-meta").textContent = `${label} (${canvas.width}×${canvas.height})`;
    document.getElementById("export-masked-btn").disabled = false;
    renderMaskCanvas();
  };
  img.src = url;
}

document.getElementById("id-file-input").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const buf = new Uint8Array(await file.arrayBuffer());
  loadImageBytesIntoMaskID(buf, file.name);
});

document.getElementById("load-sample-id").addEventListener("click", async () => {
  // Generate realistic specimen ID card in offscreen canvas
  const off = document.createElement("canvas");
  off.width = 760;
  off.height = 460;
  const octx = off.getContext("2d");
  const grad = octx.createLinearGradient(0, 0, 760, 460);
  grad.addColorStop(0, "#10213d");
  grad.addColorStop(1, "#0a1426");
  octx.fillStyle = grad;
  octx.fillRect(0, 0, 760, 460);
  octx.strokeStyle = "#38bdf8";
  octx.lineWidth = 3;
  octx.strokeRect(18, 18, 724, 424);

  octx.fillStyle = "#38bdf8";
  octx.font = "700 22px ui-sans-serif, sans-serif";
  octx.fillText("SPECIMEN IDENTITY CARD — SAMPLE DEMO", 40, 62);
  octx.fillStyle = "#1d3155";
  octx.fillRect(42, 92, 160, 200);
  octx.fillStyle = "#93a4c3";
  octx.font = "600 15px ui-monospace, monospace";
  octx.fillText("[PHOTO]", 90, 195);

  octx.fillStyle = "#e6edf7";
  octx.font = "700 20px ui-monospace, monospace";
  octx.fillText("NAME:    ALEX MORGAN", 232, 128);
  octx.fillText("DOB:     1995-04-12", 232, 166);
  octx.fillText("DOC NO:  X904-8812-4421", 232, 204);
  octx.fillText("TAX ID:  ***-**-9921", 232, 242);
  octx.fillStyle = "#93a4c3";
  octx.font = "600 15px ui-monospace, monospace";
  octx.fillText("ID<SPECIMEN<<ALEX<MORGAN<<<<<<<<<<<<<<<<<<<<", 42, 368);
  octx.fillText("X904881244219504129M3012271<<<<<<<<<<<<<<<04", 42, 398);

  const blob = await new Promise((resolve) => off.toBlob(resolve, "image/png"));
  const bytes = new Uint8Array(await blob.arrayBuffer());
  loadImageBytesIntoMaskID(bytes, "specimen-demo-id.png");
});

["wm-recipient", "wm-purpose", "wm-opacity", "wm-angle", "redact-mode"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => {
    document.getElementById("wm-opacity-val").textContent = document.getElementById("wm-opacity").value + "%";
    document.getElementById("wm-angle-val").textContent = document.getElementById("wm-angle").value + "deg";
    renderMaskCanvas();
  });
});

document.querySelectorAll(".swatch").forEach((btn) => {
  btn.addEventListener("click", () => {
    wmColor = btn.dataset.color;
    document.querySelectorAll(".swatch").forEach((b) => b.classList.toggle("active", b === btn));
    renderMaskCanvas();
  });
});

document.getElementById("undo-redact").addEventListener("click", () => {
  redactions.pop();
  renderMaskCanvas();
});
document.getElementById("clear-redact").addEventListener("click", () => {
  redactions = [];
  renderMaskCanvas();
});

document.getElementById("export-masked-btn").addEventListener("click", async () => {
  if (!loadedImg || !wasmReady) return;
  const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
  let outBytes = new Uint8Array(await blob.arrayBuffer());
  const statusEl = document.getElementById("export-status");

  if (document.getElementById("embed-lsb-toggle").checked) {
    const recipient = document.getElementById("wm-recipient").value.trim() || "recipient";
    const purpose = document.getElementById("wm-purpose").value.trim() || "verification";
    const traced = window.maskidEmbedTracePNG(outBytes, recipient, purpose);
    if (!traced.ok) {
      statusEl.textContent = "Trace embed failed: " + traced.error;
      return;
    }
    outBytes = traced.data;
    const p = JSON.parse(traced.payload);
    statusEl.innerHTML = `<span style="color:#34d399">Exported clean PNG with LSB trace token <code>${esc(p.token_id)}</code> for <strong>${esc(p.recipient)}</strong>.</span>`;
  } else {
    statusEl.innerHTML = `<span style="color:#34d399">Exported clean EXIF-free PNG (${outBytes.length} bytes).</span>`;
  }

  lastExportedBytes = outBytes;
  document.getElementById("verify-last-btn").disabled = false;
  triggerDownload(outBytes, "maskid-protected.png", "image/png");
});

document.getElementById("verify-last-btn").addEventListener("click", () => {
  if (!lastExportedBytes) return;
  document.querySelector('.tab-btn[data-tab="tracer"]').click();
  verifyPNGTrace(lastExportedBytes, "maskid-protected.png");
});

// ---------------- TAB 2: CLEANDOC ----------------
async function inspectAnyFile(bytes, filename) {
  if (!wasmReady) return;
  const low = filename.toLowerCase();
  const badgesEl = document.getElementById("cd-badges");
  const findingsEl = document.getElementById("cd-findings");
  const jsonEl = document.getElementById("cd-json");
  const dlEl = document.getElementById("cd-download-area");
  dlEl.innerHTML = "";

  let res, cleanName, mime;
  if (low.endsWith(".pdf") || String.fromCharCode(...bytes.slice(0, 5)) === "%PDF-") {
    const uriToggle = document.getElementById("pdf-uri-toggle").checked;
    res = window.maskidInspectDisarmPDF(bytes, uriToggle);
    cleanName = "disarmed-" + filename.replace(/\.pdf$/i, "") + ".pdf";
    mime = "application/pdf";
  } else if (low.endsWith(".svg") || new TextDecoder().decode(bytes.slice(0, 200)).toLowerCase().includes("<svg")) {
    res = window.maskidSanitizeSVG(bytes);
    cleanName = "sanitized-" + filename.replace(/\.svg$/i, "") + ".svg";
    mime = "image/svg+xml";
  } else {
    res = window.maskidScrubImage(bytes);
    cleanName = "scrubbed-" + filename;
    mime = bytes[0] === 0xff ? "image/jpeg" : "image/png";
  }

  if (!res.ok) {
    badgesEl.innerHTML = `<span class="pill bad">Error</span>`;
    findingsEl.innerHTML = `<li>${esc(res.error)}</li>`;
    jsonEl.textContent = JSON.stringify(res, null, 2);
    return;
  }

  const rep = JSON.parse(res.report);
  jsonEl.textContent = JSON.stringify(rep, null, 2);
  const risk = rep.risk_level || (rep.has_gps ? "high" : rep.bytes_removed > 0 ? "medium" : "clean");
  const riskCls = risk === "critical" || risk === "high" ? "bad" : risk === "medium" || risk === "low" ? "warn" : "ok";

  badgesEl.innerHTML =
    `<span class="pill ${riskCls}">Risk: ${esc(risk.toUpperCase())}</span>` +
    `<span class="pill ${rep.clean_verified ? "ok" : "bad"}">${rep.clean_verified ? "Clean Verified" : "Residual Threat"}</span>`;

  const items = [];
  if (rep.findings) {
    for (const f of rep.findings) {
      items.push(typeof f === "string" ? f : `[${String(f.severity || "").toUpperCase()}] ${f.summary || f.detail || f.token}`);
    }
  }
  if (rep.extracted_uris && rep.extracted_uris.length) {
    items.push("Extracted URIs (not opened): " + rep.extracted_uris.join(", "));
  }
  if (items.length === 0) items.push("No active threats or risky metadata detected.");
  findingsEl.innerHTML = items.map((i) => `<li>${esc(i)}</li>`).join("");

  const dlBtn = document.createElement("button");
  dlBtn.type = "button";
  dlBtn.className = "btn primary";
  dlBtn.textContent = "Download Disarmed Safe Copy (" + cleanName + ")";
  dlBtn.addEventListener("click", () => triggerDownload(res.data, cleanName, mime));
  dlEl.appendChild(dlBtn);
}

document.getElementById("cd-file-input").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  inspectAnyFile(new Uint8Array(await f.arrayBuffer()), f.name);
});

document.getElementById("demo-pdf-btn").addEventListener("click", () => {
  const samplePDF = `%PDF-1.7
1 0 obj
<< /Type /Catalog /OpenAction 2 0 R >>
endobj
2 0 obj
<< /S /JavaScript /JS (app.alert('untrusted script')) /Next 3 0 R >>
endobj
3 0 obj
<< /S /Launch /F (powershell.exe) /URI (https://tracker.invalid/ping?doc=1) >>
endobj
%%EOF`;
  inspectAnyFile(new TextEncoder().encode(samplePDF), "sample-threat.pdf");
});

document.getElementById("demo-svg-btn").addEventListener("click", () => {
  const sampleSVG = `<svg xmlns="http://www.w3.org/2000/svg" onload="alert('xss')" width="240" height="80">
  <script>console.log('exfiltrate')</script>
  <image href="https://beacon.invalid/open.png" width="1" height="1"/>
  <rect width="240" height="80" fill="#38bdf8" onclick="pwn()"/>
</svg>`;
  inspectAnyFile(new TextEncoder().encode(sampleSVG), "sample-xss.svg");
});

document.getElementById("demo-jpg-btn").addEventListener("click", () => {
  // Minimal valid JPEG container with APP1 EXIF GPS tag (0x8825) + COM comment
  const exifBytes = new Uint8Array([
    0xff, 0xd8,
    0xff, 0xe1, 0x00, 0x22,
    0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
    0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00,
    0xff, 0xfe, 0x00, 0x12, 0x50, 0x68, 0x6f, 0x6e, 0x65, 0x2d, 0x47, 0x50, 0x53, 0x2d, 0x4d, 0x65, 0x74, 0x61, 0x64, 0x61,
    0xff, 0xda, 0x00, 0x04, 0x01, 0x01, 0xff, 0xd9
  ]);
  inspectAnyFile(exifBytes, "sample-gps.jpg");
});

// Safe QR Inspector
document.getElementById("qr-file-input").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  const outEl = document.getElementById("qr-result");
  if (!f) return;
  if (!("BarcodeDetector" in window)) {
    outEl.innerHTML = `<span style="color:#fbbf24">Native <code>BarcodeDetector</code> API is not available in this browser (try Chrome/Edge/Android). MaskID will not upload your QR photo externally.</span>`;
    return;
  }
  try {
    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    const bmp = await createImageBitmap(f);
    const codes = await detector.detect(bmp);
    if (!codes.length) {
      outEl.textContent = "No QR code detected in image.";
      return;
    }
    const raw = codes[0].rawValue || "";
    const risks = analyzeQRPayload(raw);
    outEl.innerHTML =
      `<strong>Decoded Payload (NOT opened):</strong><br><code>${esc(raw)}</code><br><br>` +
      `<strong>Safety Assessment:</strong> ${risks.map((r) => esc(r)).join(" · ")}`;
  } catch (err) {
    outEl.textContent = "QR scan failed: " + err.message;
  }
});

function analyzeQRPayload(raw) {
  const low = raw.trim().toLowerCase();
  const flags = [];
  if (low.startsWith("javascript:") || low.startsWith("data:")) flags.push("CRITICAL: Executable script URI");
  if (low.startsWith("http://")) flags.push("WARN: Unencrypted HTTP link");
  try {
    const u = new URL(raw);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(u.hostname)) flags.push("HIGH: Direct IPv4 literal host");
    if (u.hostname.startsWith("xn--") || u.hostname.includes(".xn--")) flags.push("HIGH: Punycode IDN lookalike risk");
    if (["bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly"].includes(u.hostname)) flags.push("MEDIUM: Obscured URL shortener");
  } catch (_) {}
  return flags.length ? flags : ["No obvious URI syntax traps detected — still verify destination domain."];
}

// ---------------- TAB 3: LEAK TRACER ----------------
function verifyPNGTrace(bytes, filename) {
  const out = document.getElementById("trace-result");
  if (!wasmReady) return;
  const res = window.maskidVerifyTracePNG(bytes);
  if (!res.ok) {
    out.innerHTML = `<span class="pill bad">No Trace Found</span><p style="margin-top:0.75rem;">${esc(res.error)} (${esc(filename)})</p>`;
    return;
  }
  const p = JSON.parse(res.payload);
  out.innerHTML =
    `<span class="pill ok">Valid MaskID Fingerprint Verified</span>` +
    `<pre class="json-pre" style="margin-top:0.85rem;">${esc(JSON.stringify(p, null, 2))}</pre>`;
}

document.getElementById("trace-file-input").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  verifyPNGTrace(new Uint8Array(await f.arrayBuffer()), f.name);
});

function triggerDownload(bytes, name, mime) {
  const blob = new Blob([bytes], { type: mime });
  const a = document.createElement("a");
  const url = URL.createObjectURL(blob);
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

initWasm();
