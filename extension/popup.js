/**
 * TRACE-AI BROWSER EXTENSION • POPUP LOGIC
 * Manages ML inference, domain checks, tab switching, and backend telemetry.
 */

const DEFAULT_BACKEND = "https://mailguard-v1.vercel.app";

const SPECIMENS = {
  o365: "URGENT: Your Microsoft 365 password expires in 2 hours. Click here to verify your account immediately or access will be revoked.",
  bec: "Hi, Are you currently available at your desk? I need an urgent wire transfer processed for an off-cycle acquisition before 3 PM. Reply immediately.",
  clean: "Hi team, please find attached the engineering sprint digest and updated test logs for review. The mailing list has been updated."
};

let currentBackend = DEFAULT_BACKEND;
let isBackendOnline = false;

document.addEventListener("DOMContentLoaded", async () => {
  await loadSettings();
  initTabs();
  initPresets();
  initActions();
  await checkBackendHealth();
});

// --- LOAD SETTINGS ---
async function loadSettings() {
  try {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      const data = await chrome.storage.local.get(["backendUrl", "threshold", "autoScan"]);
      if (data.backendUrl) currentBackend = data.backendUrl;
      const thInput = document.getElementById("cfg-threshold");
      const thVal = document.getElementById("cfg-threshold-val");
      const urlInput = document.getElementById("cfg-backend-url");
      const autoInput = document.getElementById("cfg-autoscan");
      if (urlInput && data.backendUrl) urlInput.value = data.backendUrl;
      if (thInput && data.threshold) {
        thInput.value = data.threshold;
        if (thVal) thVal.textContent = Number(data.threshold).toFixed(2);
      }
      if (autoInput && typeof data.autoScan === "boolean") autoInput.checked = data.autoScan;
    }
  } catch (e) {
    console.log("Using default settings", e);
  }
}

// --- TAB SWITCHING ---
function initTabs() {
  const navBtns = document.querySelectorAll(".nav-btn");
  navBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      navBtns.forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));

      btn.classList.add("active");
      const tabId = btn.getAttribute("data-tab");
      const pane = document.getElementById(tabId);
      if (pane) pane.classList.add("active");
    });
  });

  // Threshold slider live readout
  const rangeInput = document.getElementById("cfg-threshold");
  const rangeVal = document.getElementById("cfg-threshold-val");
  if (rangeInput && rangeVal) {
    rangeInput.addEventListener("input", () => {
      rangeVal.textContent = Number(rangeInput.value).toFixed(2);
    });
  }
}

// --- SPECIMEN PRESETS ---
function initPresets() {
  const textInput = document.getElementById("quick-text-input");
  document.querySelectorAll(".mini-specimen-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const presetKey = btn.getAttribute("data-preset");
      if (SPECIMENS[presetKey] && textInput) {
        textInput.value = SPECIMENS[presetKey];
        evaluateQuickText();
      }
    });
  });
}

// --- ACTION BUTTONS ---
function initActions() {
  // Quick evaluate
  const btnEval = document.getElementById("btn-evaluate-text");
  if (btnEval) btnEval.addEventListener("click", evaluateQuickText);

  const btnClear = document.getElementById("btn-clear-quick");
  if (btnClear) {
    btnClear.addEventListener("click", () => {
      const textInput = document.getElementById("quick-text-input");
      if (textInput) textInput.value = "";
      const resultCard = document.getElementById("quick-result-card");
      if (resultCard) resultCard.style.display = "none";
    });
  }

  // Domain check
  const btnDomain = document.getElementById("btn-check-domain");
  if (btnDomain) btnDomain.addEventListener("click", evaluateDomain);

  // Scan active tab
  const btnScanTab = document.getElementById("btn-scan-active-tab");
  if (btnScanTab) btnScanTab.addEventListener("click", scanActiveTab);

  // Save settings
  const btnSave = document.getElementById("btn-save-settings");
  if (btnSave) {
    btnSave.addEventListener("click", async () => {
      const urlInput = document.getElementById("cfg-backend-url");
      const thInput = document.getElementById("cfg-threshold");
      const autoInput = document.getElementById("cfg-autoscan");
      currentBackend = (urlInput ? urlInput.value.trim() : DEFAULT_BACKEND) || DEFAULT_BACKEND;
      const threshold = thInput ? parseFloat(thInput.value) : 0.5;
      const autoScan = autoInput ? autoInput.checked : true;

      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        await chrome.storage.local.set({ backendUrl: currentBackend, threshold, autoScan });
      }
      btnSave.textContent = "Saved!";
      setTimeout(() => { btnSave.textContent = "Save Configuration"; }, 1200);
      await checkBackendHealth();
    });
  }
}

// --- HEALTH CHECK ---
async function checkBackendHealth() {
  const dot = document.getElementById("status-dot");
  const text = document.getElementById("status-text");
  try {
    const res = await fetch(`${currentBackend}/api/info`, { method: "GET" });
    if (res.ok) {
      isBackendOnline = true;
      if (dot) { dot.className = "status-dot online"; }
      if (text) { text.textContent = "ML Online"; }
      return;
    }
  } catch (e) {
    // Backend offline
  }
  isBackendOnline = false;
  if (dot) { dot.className = "status-dot offline"; }
  if (text) { text.textContent = "Local Heuristic"; }
}

// --- QUICK TEXT EVALUATION ---
async function evaluateQuickText() {
  const textInput = document.getElementById("quick-text-input");
  if (!textInput || !textInput.value.trim()) return;

  const text = textInput.value.trim();
  const thInput = document.getElementById("cfg-threshold");
  const threshold = thInput ? parseFloat(thInput.value) : 0.50;

  const resultCard = document.getElementById("quick-result-card");
  const verdictBanner = document.getElementById("quick-verdict-banner");
  const verdictTitle = document.getElementById("quick-verdict-title");
  const verdictScore = document.getElementById("quick-verdict-score");
  const meterFill = document.getElementById("quick-meter-fill");
  const tokensCloud = document.getElementById("quick-tokens-cloud");

  let threatProb = 0;
  let classification = "BENIGN / SAFE";
  let tokens = [];

  if (isBackendOnline) {
    try {
      const res = await fetch(`${currentBackend}/api/ml/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, threshold })
      });
      if (res.ok) {
        const data = await res.json();
        threatProb = data.threat_probability;
        classification = data.classification;
        tokens = data.detected_threat_tokens || [];
      }
    } catch (e) {
      // fallback to offline
      const local = localHeuristicScore(text, threshold);
      threatProb = local.threatProb;
      classification = local.classification;
      tokens = local.tokens;
    }
  } else {
    const local = localHeuristicScore(text, threshold);
    threatProb = local.threatProb;
    classification = local.classification;
    tokens = local.tokens;
  }

  // Render UI
  if (resultCard) resultCard.style.display = "block";
  if (verdictScore) verdictScore.textContent = `${threatProb.toFixed(1)}%`;
  if (meterFill) meterFill.style.width = `${Math.min(100, Math.max(0, threatProb))}%`;

  if (threatProb >= 70) {
    if (verdictBanner) verdictBanner.className = "verdict-banner critical";
    if (verdictTitle) verdictTitle.textContent = "CRITICAL THREAT / PHISHING";
  } else if (threatProb >= 35) {
    if (verdictBanner) verdictBanner.className = "verdict-banner scam";
    if (verdictTitle) verdictTitle.textContent = "SCAM LIKELY / SUSPICIOUS";
  } else {
    if (verdictBanner) verdictBanner.className = "verdict-banner benign";
    if (verdictTitle) verdictTitle.textContent = "BENIGN / AUTHENTIC EMAIL";
  }

  if (tokensCloud) {
    tokensCloud.innerHTML = "";
    if (tokens.length === 0) {
      tokensCloud.innerHTML = "<span style='color: #666; font-size: 10px;'>No high-magnitude threat n-grams found.</span>";
    } else {
      tokens.forEach(tok => {
        const chip = document.createElement("span");
        chip.className = "token-chip threat";
        chip.textContent = `${tok.token} (+${Number(tok.weight).toFixed(2)})`;
        tokensCloud.appendChild(chip);
      });
    }
  }
}

// --- DOMAIN INSPECTION ---
async function evaluateDomain() {
  const domainInput = document.getElementById("domain-input");
  if (!domainInput || !domainInput.value.trim()) return;

  const target = domainInput.value.trim();
  const resCard = document.getElementById("domain-result-card");
  if (!resCard) return;

  resCard.style.display = "block";
  resCard.innerHTML = "<p style='font-size: 11px; color:#666;'>Inspecting domain structure...</p>";

  if (isBackendOnline) {
    try {
      const res = await fetch(`${currentBackend}/api/intelligence/analyze-domain-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: target, url: target.startsWith("http") ? target : `https://${target}` })
      });
      if (res.ok) {
        const data = await res.json();
        renderDomainResult(data, target);
        return;
      }
    } catch (e) {
      console.warn("Domain API failed, fallback to local check", e);
    }
  }

  // Local fallback
  const localData = localDomainCheck(target);
  renderDomainResult(localData, target);
}

function renderDomainResult(data, target) {
  const resCard = document.getElementById("domain-result-card");
  if (!resCard) return;

  const isSuspicious = data.is_suspicious || (data.risk_score && data.risk_score >= 40);
  const targetBrand = data.target_brand || data.homoglyph_target || "None (Generic)";
  const score = data.risk_score || (isSuspicious ? 85 : 15);

  resCard.innerHTML = `
    <div class="verdict-banner ${score >= 70 ? 'critical' : score >= 35 ? 'scam' : 'benign'}">
      <div class="verdict-header">
        <span class="verdict-title">${score >= 70 ? 'HIGH RISK LOOKALIKE' : score >= 35 ? 'SUSPICIOUS DOMAIN' : 'AUTHENTIC DOMAIN'}</span>
        <span class="verdict-score">${score}%</span>
      </div>
    </div>
    <div style="font-size: 11px; margin-top: 6px; line-height: 1.5;">
      <div><strong>Target Brand:</strong> <span style="font-family: var(--font-mono);">${targetBrand}</span></div>
      <div><strong>Homoglyph Detection:</strong> ${data.substitutions && data.substitutions.length > 0 ? data.substitutions.join(", ") : 'No character spoofing'}</div>
      <div><strong>Suspicious Tokens:</strong> ${data.suspicious_tokens && data.suspicious_tokens.length > 0 ? data.suspicious_tokens.join(", ") : 'None'}</div>
    </div>
  `;
}

// --- SCAN ACTIVE TAB ---
async function scanActiveTab() {
  const container = document.getElementById("scan-result-container");
  if (!container) return;
  container.style.display = "block";
  container.innerHTML = "<p style='font-size: 11px; color:#666;'>Extracting email DOM from active tab...</p>";

  if (typeof chrome === "undefined" || !chrome.tabs) {
    container.innerHTML = "<p style='font-size: 11px; color: #B81818;'>Tabs API not available in standalone mode. Open in a webmail tab.</p>";
    return;
  }

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) {
      container.innerHTML = "<p style='font-size: 11px; color: #666;'>No active tab detected.</p>";
      return;
    }

    chrome.tabs.sendMessage(tab.id, { action: "EXTRACT_EMAIL_CONTENT" }, async (response) => {
      if (chrome.runtime.lastError || !response || !response.success) {
        container.innerHTML = `
          <div style="font-size: 11px; line-height: 1.4; color: #555; background: var(--bauhaus-canvas); padding: 8px; border: 1.5px solid var(--bauhaus-black);">
            <strong>No active email detected.</strong><br>
            Please open an email in <strong>Gmail</strong> or <strong>Outlook</strong> to automatically extract and inspect threat markers.
          </div>
        `;
        return;
      }

      const { sender, subject, body, links } = response.data;
      const combinedText = `${subject}\n\n${body}`;
      
      // Perform evaluation
      let threatProb = 50;
      if (isBackendOnline) {
        try {
          const res = await fetch(`${currentBackend}/api/ml/predict`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ text: combinedText, threshold: 0.50 })
          });
          if (res.ok) {
            const mlData = await res.json();
            threatProb = mlData.threat_probability;
          }
        } catch (e) {
          threatProb = localHeuristicScore(combinedText, 0.50).threatProb;
        }
      } else {
        threatProb = localHeuristicScore(combinedText, 0.50).threatProb;
      }

      container.innerHTML = `
        <div class="verdict-banner ${threatProb >= 70 ? 'critical' : threatProb >= 35 ? 'scam' : 'benign'}">
          <div class="verdict-header">
            <span class="verdict-title">${threatProb >= 70 ? 'CRITICAL THREAT DETECTED' : threatProb >= 35 ? 'SCAM LIKELY' : 'AUTHENTIC MESSAGE'}</span>
            <span class="verdict-score">${threatProb.toFixed(1)}%</span>
          </div>
        </div>
        <div style="font-size: 10.5px; margin-top: 6px; line-height: 1.4;">
          <div><strong>Sender:</strong> <span style="font-family: var(--font-mono);">${sender || 'Unknown'}</span></div>
          <div><strong>Subject:</strong> ${subject || '(No Subject)'}</div>
          <div><strong>Hyperlinks Found:</strong> ${links ? links.length : 0}</div>
        </div>
      `;
    });
  } catch (err) {
    container.innerHTML = `<p style='font-size: 11px; color:#B81818;'>Scan failed: ${err.message}</p>`;
  }
}

// --- LOCAL HEURISTIC FALLBACK (OFFLINE RESILIENCE) ---
function localHeuristicScore(text, threshold) {
  const lower = text.toLowerCase();
  const threatKeywords = [
    { token: "click", weight: 2.34 },
    { token: "password", weight: 2.10 },
    { token: "verify", weight: 2.05 },
    { token: "urgent", weight: 1.95 },
    { token: "account", weight: 1.85 },
    { token: "wire transfer", weight: 2.20 },
    { token: "immediate", weight: 1.60 },
    { token: "expires", weight: 1.70 },
    { token: "bank", weight: 1.50 },
    { token: "confidential", weight: 1.45 }
  ];

  let rawScore = 0;
  const detected = [];
  threatKeywords.forEach(kw => {
    if (lower.includes(kw.token)) {
      rawScore += kw.weight;
      detected.push(kw);
    }
  });

  const threatProb = Math.min(99.4, Math.max(0.5, (rawScore / (rawScore + 2.5)) * 100));
  const isThreat = threatProb >= (threshold * 100);

  return {
    threatProb,
    classification: isThreat ? "PHISHING / THREAT" : "BENIGN / SAFE",
    tokens: detected
  };
}

function localDomainCheck(domain) {
  const clean = domain.toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  const substitutions = [];
  let score = 10;
  let targetBrand = "None";

  if (clean.includes("0")) { substitutions.push("0 → o"); score += 35; }
  if (clean.includes("1") || clean.includes("l")) { substitutions.push("1/l → i"); score += 20; }
  if (clean.includes("rn")) { substitutions.push("rn → m"); score += 30; }

  const brands = ["microsoft", "google", "apple", "paypal", "amazon", "netflix", "bank"];
  for (const b of brands) {
    if (clean.includes(b) && !clean.endsWith(`.${b}.com`) && !clean.endsWith(`${b}.com`)) {
      targetBrand = b.toUpperCase();
      score += 45;
      break;
    }
  }

  return {
    risk_score: Math.min(99, score),
    is_suspicious: score >= 40,
    target_brand: targetBrand,
    substitutions,
    suspicious_tokens: clean.includes("security") || clean.includes("verify") || clean.includes("login") ? ["security/verify token"] : []
  };
}
