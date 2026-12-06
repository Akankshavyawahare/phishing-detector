/**
 * PhishGuard AI — Frontend JavaScript
 * =====================================
 * Handles URL scanning, result rendering, and UI interactions.
 */

const API_BASE = "http://localhost:3000/api";

// ── Utility Functions ────────────────────────────────────────────────────────

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

function showLoading(message = "Analyzing URL...") {
  const overlay = $("#loadingOverlay");
  if (!overlay) return;
  const text = overlay.querySelector(".loading-text");
  if (text) text.textContent = message;
  overlay.classList.add("active");
}

function hideLoading() {
  const overlay = $("#loadingOverlay");
  if (overlay) overlay.classList.remove("active");
}

function getRiskClass(riskScore) {
  if (riskScore >= 0.61) return "danger";
  if (riskScore >= 0.31) return "warn";
  return "safe";
}

function getThreatEmoji(threatLevel) {
  const map = { "HIGH RISK": "🔴", "SUSPICIOUS": "🟡", "SAFE": "🟢" };
  return map[threatLevel] || "⚪";
}

function formatDate(dateStr) {
  return new Date(dateStr).toLocaleString("en-IN", {
    day: "2-digit", month: "short", year: "numeric",
    hour: "2-digit", minute: "2-digit"
  });
}

function truncateURL(url, maxLen = 45) {
  return url.length > maxLen ? url.slice(0, maxLen) + "…" : url;
}

function animateNumber(el, target, duration = 1000) {
  const start = Date.now();
  const initial = 0;
  function update() {
    const elapsed = Date.now() - start;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(initial + (target - initial) * eased);
    if (progress < 1) requestAnimationFrame(update);
  }
  requestAnimationFrame(update);
}

// ── URL Validation ────────────────────────────────────────────────────────────
function validateURL(url) {
  if (!url || url.trim() === "") return "Please enter a URL.";
  if (url.length > 2048) return "URL is too long (max 2048 characters).";
  const pattern = /^(https?:\/\/)?[\w\-]+(\.[\w\-]+)+/i;
  if (!pattern.test(url.trim())) return "Please enter a valid URL (e.g. https://example.com).";
  return null;
}

// ── Main Scan Function ────────────────────────────────────────────────────────
async function scanURL(url) {
  const error = validateURL(url);
  if (error) {
    showError(error);
    return null;
  }

  showLoading("🔍 Extracting URL features...");

  // Simulate multi-step loading messages
  const messages = [
    "⚙️  Running ML analysis...",
    "📊 Calculating risk score...",
    "🛡️  Classifying threat level...",
  ];
  let i = 0;
  const msgInterval = setInterval(() => {
    const overlay = $("#loadingOverlay");
    const text = overlay?.querySelector(".loading-text");
    if (text && i < messages.length) {
      text.textContent = messages[i++];
    }
  }, 700);

  try {
    const res = await fetch(`${API_BASE}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url.trim() }),
    });

    clearInterval(msgInterval);
    const data = await res.json();

    if (!res.ok || !data.success) {
      showError(data.error || data.detail || "Scan failed. Please try again.");
      return null;
    }

    return data.data;
  } catch (err) {
    clearInterval(msgInterval);
    showError("Cannot connect to server. Ensure Node.js backend is running.");
    return null;
  } finally {
    hideLoading();
  }
}

// ── Result Rendering ──────────────────────────────────────────────────────────
function renderResult(result, container) {
  if (!container) return;

  const riskClass = getRiskClass(result.riskScore);
  const pct = result.riskPercentage;
  const threatEmoji = getThreatEmoji(result.threatLevel);

  const indicatorsHTML = result.featuresDetected && result.featuresDetected.length > 0
    ? result.featuresDetected.map((ind, idx) => `
        <div class="indicator-item" style="animation-delay:${idx * 0.08}s">
          <div class="indicator-dot"></div>
          <span>${ind}</span>
        </div>`).join("")
    : `<div class="indicator-item" style="border-color:rgba(0,255,136,0.2);background:rgba(0,255,136,0.05)">
        <div class="indicator-dot" style="background:var(--safe-color)"></div>
        <span>No suspicious patterns detected</span>
       </div>`;

  container.innerHTML = `
    <div class="card" style="animation: slideIn 0.5s ease">
      <div class="card-header d-flex align-items-center justify-content-between">
        <div>
          <div class="section-label">Scan Complete</div>
          <h5 class="mb-0 mt-1" style="font-family:var(--font-display);font-weight:700;">
            ${threatEmoji} ${result.threatLevel}
          </h5>
        </div>
        <span class="threat-badge ${riskClass}">${result.threatLevel}</span>
      </div>
      <div class="card-body">

        <!-- URL Scanned -->
        <div class="mb-3 p-3" style="background:rgba(0,212,255,0.05);border-radius:8px;border:1px solid var(--border);">
          <div class="section-label mb-1">URL Scanned</div>
          <div class="text-mono" style="font-size:0.85rem;color:var(--accent-cyan);word-break:break-all;">${result.url}</div>
        </div>

        <!-- Risk Score -->
        <div class="mb-4">
          <div class="d-flex justify-content-between align-items-center mb-2">
            <span class="section-label">Risk Score</span>
            <span style="font-family:var(--font-display);font-weight:800;font-size:1.4rem;" class="text-${riskClass === 'danger' ? 'red' : riskClass === 'warn' ? 'orange' : 'green'}">
              <span id="animatedScore">0</span>%
            </span>
          </div>
          <div class="risk-progress">
            <div class="risk-progress-bar ${riskClass}" id="progressBar" style="width:0%"></div>
          </div>
        </div>

        <!-- Prediction -->
        <div class="row g-3 mb-4">
          <div class="col-6">
            <div class="p-3 text-center" style="background:rgba(255,255,255,0.02);border:1px solid var(--border);border-radius:8px;">
              <div class="section-label">Prediction</div>
              <div style="font-family:var(--font-display);font-weight:700;font-size:1.1rem;margin-top:0.3rem;text-transform:capitalize;">
                ${result.prediction}
              </div>
            </div>
          </div>
          <div class="col-6">
            <div class="p-3 text-center" style="background:rgba(255,255,255,0.02);border:1px solid var(--border);border-radius:8px;">
              <div class="section-label">Confidence</div>
              <div style="font-family:var(--font-display);font-weight:700;font-size:1.1rem;margin-top:0.3rem;">
                ${(result.confidence * 100).toFixed(1)}%
              </div>
            </div>
          </div>
        </div>

        <!-- Suspicious Indicators -->
        <div>
          <div class="section-label mb-2">⚠ Suspicious Indicators</div>
          ${indicatorsHTML}
        </div>

        <!-- Scan time -->
        <div class="mt-3 text-mono" style="font-size:0.72rem;color:var(--text-muted);">
          Scan completed in ${result.scanDurationMs || '—'}ms &nbsp;•&nbsp; ${new Date(result.scannedAt).toLocaleString()}
        </div>

      </div>
    </div>`;

  // Animate progress bar
  setTimeout(() => {
    const bar = $("#progressBar");
    if (bar) bar.style.width = pct + "%";

    const scoreEl = $("#animatedScore");
    if (scoreEl) animateNumber(scoreEl, Math.round(pct));
  }, 100);
}

// ── Error Display ─────────────────────────────────────────────────────────────
function showError(message) {
  const errEl = $("#errorMessage");
  if (errEl) {
    errEl.textContent = "⚠ " + message;
    errEl.style.display = "block";
    setTimeout(() => { errEl.style.display = "none"; }, 6000);
  } else {
    alert(message);
  }
}

// ── Quick Scan (Home Page) ────────────────────────────────────────────────────
function initQuickScan() {
  const form = $("#quickScanForm");
  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const urlInput = $("#quickScanURL");
    const url = urlInput?.value?.trim();

    const result = await scanURL(url);
    if (result) {
      // Store in session for result page
      sessionStorage.setItem("lastScanResult", JSON.stringify(result));
      window.location.href = "scanner.html#result";
    }
  });
}

// ── DOM Ready ─────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  initQuickScan();

  // Highlight active nav link
  const current = window.location.pathname.split("/").pop() || "index.html";
  $$(".nav-link").forEach((link) => {
    const href = link.getAttribute("href") || "";
    if (href.includes(current)) link.classList.add("active");
  });
});
