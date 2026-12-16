/**
 * TRACE-AI BROWSER EXTENSION • WEBMAIL CONTENT SCRIPT
 * High-Performance, Non-Obtrusive Left-Side Companion Dock
 * Zero DOM tampering on Gmail/Outlook message containers (prevents crashes)
 */

(function () {
  const COMPANION_DOCK_ID = "trace-ai-companion-dock";
  const DEFAULT_BACKEND = "https://mailguard-v1.vercel.app";

  let lastScannedEmailId = null;
  let isDockExpanded = false;
  let mutationDebounceTimer = null;
  let isExtracting = false;

  // Initialize safely
  function init() {
    try {
      injectLeftCompanionDock();
      setupMutationObserver();
      setupNavigationListeners();
    } catch (err) {
      console.warn("[TRACE-AI] Content script initialization error:", err);
    }
  }

  // ============================================================
  // 1. INJECT LEFT-SIDE HANGING COMPANION DOCK
  // Pinned exclusively to document.body (Never modifies email DOM)
  // ============================================================
  function injectLeftCompanionDock() {
    try {
      if (document.getElementById(COMPANION_DOCK_ID)) return;

      const savedState = sessionStorage.getItem("trace_ai_companion_state");
      isDockExpanded = savedState === "expanded";

      const dock = document.createElement("aside");
      dock.id = COMPANION_DOCK_ID;
      dock.className = `trace-ai-companion-dock ${isDockExpanded ? 'is-expanded' : 'is-collapsed'}`;
      dock.setAttribute("aria-label", "TRACE-AI Threat Defense Companion");

      dock.innerHTML = `
        <!-- LEFT HANGING TAB (ALWAYS ACCESSIBLE WITHOUT OBSCURING MAIL) -->
        <button type="button" class="companion-tab-handle" id="companion-tab-trigger" title="TRACE-AI Threat Companion • Click to Expand/Collapse">
          <div class="companion-handle-marks" aria-hidden="true">
            <span class="geo-mark-circle"></span>
            <span class="geo-mark-square"></span>
            <span class="geo-mark-triangle"></span>
          </div>
          <span class="companion-handle-label">TRACE-AI</span>
          <span class="companion-handle-beacon beacon-safe" id="companion-beacon" title="Defense Active"></span>
        </button>

        <!-- SLIDE-OUT BAUHAUS COMPANION DRAWER -->
        <div class="companion-panel" id="companion-panel-body">
          <div class="companion-panel-header">
            <div class="companion-brand">
              <div class="companion-brand-marks" aria-hidden="true">
                <span class="geo-mark-circle"></span>
                <span class="geo-mark-square"></span>
                <span class="geo-mark-triangle"></span>
              </div>
              <span class="companion-title-text">TRACE-AI SHIELD</span>
            </div>
            <div class="companion-header-actions">
              <button type="button" class="companion-hide-btn" id="companion-btn-hide" title="Hide Companion to Edge Tab">
                <span>◀ HIDE</span>
              </button>
              <button type="button" class="companion-hide-btn" id="companion-btn-dismiss" title="Minimize entire dock" style="padding: 3px 6px;">
                <span>✕</span>
              </button>
            </div>
          </div>

          <div class="companion-panel-body">
            <!-- Active Target Email Summary -->
            <div class="companion-email-card">
              <div class="companion-card-label">
                <span>TARGET SPECIMEN</span>
                <span id="companion-scan-status">MONITORING</span>
              </div>
              <div class="companion-card-sender" id="companion-sender-display">Awaiting open email...</div>
              <div class="companion-card-subject" id="companion-subject-display">Open a message to scan</div>
            </div>

            <!-- Real-Time Contextual Verdict Card -->
            <div class="companion-verdict-card verdict-benign" id="companion-verdict-card">
              <div class="companion-verdict-top">
                <span class="verdict-badge-label" id="companion-verdict-badge">AUTHENTIC • READY</span>
                <span class="verdict-score-pill" id="companion-score-pill">0.0% RISK</span>
              </div>
              <p class="verdict-advice-text" id="companion-advice-text">
                TRACE-AI machine learning engine is active. Ready to evaluate email headers and n-gram vectors.
              </p>
              <div class="companion-tokens-box" id="companion-tokens-box" style="display: none;">
                <!-- Flagged tokens rendered dynamically -->
              </div>
            </div>

            <!-- Actions -->
            <div class="companion-actions-row">
              <button type="button" class="btn-companion-scan" id="companion-btn-scan">
                <span>🛡️ SCAN CURRENT EMAIL</span>
              </button>
              <a href="${DEFAULT_BACKEND}/#stage-inference" target="_blank" class="link-companion-studio">
                INSPECT IN TRACE-AI STUDIO &rarr;
              </a>
            </div>
          </div>
        </div>
      `;

      // Safe attach to body
      (document.body || document.documentElement).appendChild(dock);

      // Bind events with defensive checks
      const tabTrigger = document.getElementById("companion-tab-trigger");
      const btnHide = document.getElementById("companion-btn-hide");
      const btnDismiss = document.getElementById("companion-btn-dismiss");
      const btnScan = document.getElementById("companion-btn-scan");

      if (tabTrigger) tabTrigger.addEventListener("click", toggleCompanionDock);
      if (btnHide) btnHide.addEventListener("click", collapseCompanionDock);
      if (btnDismiss) {
        btnDismiss.addEventListener("click", () => {
          collapseCompanionDock();
          dock.style.opacity = "0.2";
          setTimeout(() => { if (dock) dock.style.opacity = "1"; }, 3000);
        });
      }
      if (btnScan) {
        btnScan.addEventListener("click", () => {
          triggerEmailScan(true);
        });
      }
    } catch (e) {
      console.warn("[TRACE-AI] Dock injection warning:", e);
    }
  }

  function toggleCompanionDock() {
    isDockExpanded = !isDockExpanded;
    updateDockState();
  }

  function collapseCompanionDock() {
    isDockExpanded = false;
    updateDockState();
  }

  function expandCompanionDock() {
    isDockExpanded = true;
    updateDockState();
  }

  function updateDockState() {
    try {
      const dock = document.getElementById(COMPANION_DOCK_ID);
      if (!dock) return;

      if (isDockExpanded) {
        dock.classList.remove("is-collapsed");
        dock.classList.add("is-expanded");
        sessionStorage.setItem("trace_ai_companion_state", "expanded");
      } else {
        dock.classList.remove("is-expanded");
        dock.classList.add("is-collapsed");
        sessionStorage.setItem("trace_ai_companion_state", "collapsed");
      }
    } catch (e) {
      // safe fallback
    }
  }

  // ============================================================
  // 2. ULTRA-DEFENSIVE NAVIGATION & MUTATION WATCHERS
  // High-performance debounce (700ms) + zero layout thrashing
  // ============================================================
  function setupNavigationListeners() {
    // Gmail/Outlook are SPAs that change hash/history when opening emails
    window.addEventListener("hashchange", scheduleInspection, { passive: true });
    window.addEventListener("popstate", scheduleInspection, { passive: true });
  }

  function setupMutationObserver() {
    if (!window.MutationObserver) return;

    const observer = new MutationObserver((mutations) => {
      // Ignore mutations originating from our own dock to prevent infinite loops
      const onlyOurChanges = mutations.every(m => {
        const t = m.target;
        return t && (t.id === COMPANION_DOCK_ID || (t.closest && t.closest("#" + COMPANION_DOCK_ID)));
      });

      if (onlyOurChanges) return;

      scheduleInspection();
    });

    observer.observe(document.body || document.documentElement, {
      childList: true,
      subtree: true
    });
  }

  function scheduleInspection() {
    if (mutationDebounceTimer) clearTimeout(mutationDebounceTimer);
    // Debounce to allow webmail SPA rendering to settle cleanly
    mutationDebounceTimer = setTimeout(() => {
      checkForOpenEmail();
    }, 700);
  }

  // ============================================================
  // 3. PASSIVE, READ-ONLY EMAIL DATA EXTRACTION
  // Uses textContent (NO innerText reflow) and NEVER mutates email DOM
  // ============================================================
  function extractEmailContent() {
    let sender = "";
    let subject = "";
    let body = "";
    let links = [];

    try {
      const hostname = window.location.hostname;

      // 1. Gmail Extraction (Passive Queries Only)
      if (hostname.includes("mail.google.com")) {
        const subjectEl = document.querySelector("h2.hP");
        if (subjectEl) subject = (subjectEl.textContent || "").trim();

        const senderEl = document.querySelector("span.gD");
        if (senderEl) {
          sender = senderEl.getAttribute("email") || (senderEl.textContent || "").trim();
        }

        // Active message body: use textContent (fast memory read, NO layout reflow!)
        const bodyEls = document.querySelectorAll(".ii.gt");
        if (bodyEls.length > 0) {
          const activeBody = bodyEls[bodyEls.length - 1];
          // Limit length to avoid memory spikes
          body = (activeBody.textContent || "").slice(0, 3000).trim();

          const aTags = activeBody.querySelectorAll("a[href]");
          for (let i = 0; i < Math.min(aTags.length, 10); i++) {
            const href = aTags[i].getAttribute("href");
            if (href && !href.startsWith("#") && !href.startsWith("mailto:")) {
              links.push(href);
            }
          }
        }
      }

      // 2. Outlook Detection
      else if (hostname.includes("outlook")) {
        const subjectEl = document.querySelector('[role="heading"][aria-level="2"], .allowTextSelection');
        if (subjectEl) subject = (subjectEl.textContent || "").trim();

        const senderEl = document.querySelector('[aria-label*="From"], div[title*="@"]');
        if (senderEl) sender = (senderEl.textContent || "").trim();

        const bodyEl = document.querySelector('[aria-label="Message body"], .ReadingPaneContainer');
        if (bodyEl) {
          body = (bodyEl.textContent || "").slice(0, 3000).trim();
          const aTags = bodyEl.querySelectorAll("a[href]");
          for (let i = 0; i < Math.min(aTags.length, 10); i++) {
            const href = aTags[i].getAttribute("href");
            if (href) links.push(href);
          }
        }
      }

      // 3. Standalone / Testbed Fallback
      else {
        const subjectEl = document.querySelector(".mockup-email-subject, h1, h2");
        if (subjectEl) subject = (subjectEl.textContent || "").trim();

        const senderEl = document.querySelector(".mockup-sender-name, [data-sender]");
        if (senderEl) sender = (senderEl.textContent || "").trim();

        const bodyEl = document.querySelector(".mockup-email-body, article, main");
        if (bodyEl) {
          body = (bodyEl.textContent || "").slice(0, 3000).trim();
        }
      }
    } catch (err) {
      console.warn("[TRACE-AI] Extraction error (safe caught):", err);
    }

    return {
      sender: sender || "",
      subject: subject || "",
      body: body || "",
      links,
      hasEmail: (body.length > 20 || subject.length > 3)
    };
  }

  function checkForOpenEmail() {
    if (isExtracting) return;
    isExtracting = true;

    try {
      const data = extractEmailContent();
      if (!data.hasEmail) {
        isExtracting = false;
        return;
      }

      const emailKey = `${data.sender}|${data.subject}|${data.body.substring(0, 80)}`;
      if (emailKey === lastScannedEmailId) {
        isExtracting = false;
        return;
      }

      // Update companion context header
      const senderDisplay = document.getElementById("companion-sender-display");
      const subjectDisplay = document.getElementById("companion-subject-display");
      if (senderDisplay) senderDisplay.textContent = data.sender || "Unspecified Sender";
      if (subjectDisplay) subjectDisplay.textContent = data.subject || "No Subject";

      // Auto-scan according to user preference
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(["autoScan"], (settings) => {
          const shouldAuto = settings && typeof settings.autoScan === "boolean" ? settings.autoScan : true;
          if (shouldAuto) {
            lastScannedEmailId = emailKey;
            triggerEmailScan(false);
          }
          isExtracting = false;
        });
      } else {
        lastScannedEmailId = emailKey;
        triggerEmailScan(false);
        isExtracting = false;
      }
    } catch (e) {
      console.warn("[TRACE-AI] Inspection error (safe caught):", e);
      isExtracting = false;
    }
  }

  // ============================================================
  // 4. TRIGGER THREAT EVALUATION & UPDATE COMPANION
  // ============================================================
  async function triggerEmailScan(manualTrigger = false) {
    try {
      const emailData = extractEmailContent();
      if (!emailData.hasEmail) {
        if (manualTrigger) {
          expandCompanionDock();
          const advice = document.getElementById("companion-advice-text");
          if (advice) advice.textContent = "Please open a specific email in Gmail or Outlook to evaluate threat risk.";
        }
        return;
      }

      const statusEl = document.getElementById("companion-scan-status");
      if (statusEl) statusEl.textContent = "ANALYZING...";

      const senderDisplay = document.getElementById("companion-sender-display");
      const subjectDisplay = document.getElementById("companion-subject-display");
      if (senderDisplay) senderDisplay.textContent = emailData.sender || "Unspecified Sender";
      if (subjectDisplay) subjectDisplay.textContent = emailData.subject || "No Subject";

      let backendUrl = DEFAULT_BACKEND;
      let threshold = 0.50;

      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        try {
          const settings = await chrome.storage.local.get(["backendUrl", "threshold"]);
          if (settings.backendUrl) backendUrl = settings.backendUrl;
          if (typeof settings.threshold === "number") threshold = settings.threshold;
        } catch (e) {}
      }

      const fullText = `${emailData.subject}\n\n${emailData.body}`;
      let result = null;

      // 1. Send via background service worker
      try {
        result = await sendBackgroundMessage({
          action: "ANALYZE_EMAIL_TEXT",
          text: fullText,
          threshold: threshold,
          backendUrl: backendUrl,
          links: emailData.links,
          sender: emailData.sender
        });
      } catch (err) {
        // Fallback to local heuristic
      }

      // 2. Local fallback if background failed
      if (!result || !result.success) {
        result = runLocalEmailEvaluation(emailData, threshold);
      }

      // 3. Update Left-Side Companion Panel
      updateCompanionVerdict(result.data);

      // 4. If manual trigger, expand companion to show verdict
      if (manualTrigger) {
        expandCompanionDock();
      }
    } catch (err) {
      console.warn("[TRACE-AI] Scan failed safely:", err);
    }
  }

  function sendBackgroundMessage(msg) {
    return new Promise((resolve) => {
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        try {
          chrome.runtime.sendMessage(msg, (response) => {
            if (chrome.runtime.lastError) {
              resolve({ success: false, error: chrome.runtime.lastError.message });
            } else {
              resolve(response || { success: false });
            }
          });
        } catch (e) {
          resolve({ success: false, error: e.message });
        }
      } else {
        resolve({ success: false });
      }
    });
  }

  // ============================================================
  // 5. UPDATE COMPANION VERDICT UI
  // ============================================================
  function updateCompanionVerdict(data) {
    try {
      if (!data) return;
      const prob = data.threat_probability || 0;
      const isCritical = prob >= 70;
      const isScam = prob >= 35 && prob < 70;

      const verdictCard = document.getElementById("companion-verdict-card");
      const badgeLabel = document.getElementById("companion-verdict-badge");
      const scorePill = document.getElementById("companion-score-pill");
      const adviceText = document.getElementById("companion-advice-text");
      const tokensBox = document.getElementById("companion-tokens-box");
      const beacon = document.getElementById("companion-beacon");
      const statusEl = document.getElementById("companion-scan-status");

      if (statusEl) statusEl.textContent = "VERIFIED";

      if (verdictCard) {
        verdictCard.className = `companion-verdict-card ${
          isCritical ? 'verdict-critical' : isScam ? 'verdict-scam' : 'verdict-benign'
        }`;
      }

      if (beacon) {
        beacon.className = `companion-handle-beacon ${
          isCritical ? 'beacon-threat' : isScam ? 'beacon-scam' : 'beacon-safe'
        }`;
      }

      if (badgeLabel) {
        badgeLabel.textContent = isCritical
          ? "CRITICAL • PHISHING THREAT"
          : isScam
          ? "SCAM LIKELY • ANOMALOUS"
          : "AUTHENTIC • SAFE EMAIL";
      }

      if (scorePill) {
        scorePill.textContent = `${prob.toFixed(1)}% RISK`;
      }

      if (adviceText) {
        adviceText.textContent = isCritical
          ? "High risk of credential harvesting or wire deception. Avoid clicking links or replying with confidential data."
          : isScam
          ? "Elevated threat markers detected. Verify sender email domain before proceeding."
          : "Email lexical structure and tokens align with standard benign correspondence.";
      }

      // Render flagged tokens
      if (tokensBox) {
        if (data.detected_threat_tokens && data.detected_threat_tokens.length > 0) {
          tokensBox.style.display = "flex";
          tokensBox.innerHTML = data.detected_threat_tokens.slice(0, 5).map(t =>
            `<span class="companion-token-pill">${escapeHtml(t.token)}</span>`
          ).join("");
        } else {
          tokensBox.style.display = "none";
          tokensBox.innerHTML = "";
        }
      }
    } catch (err) {
      console.warn("[TRACE-AI] Verdict render error:", err);
    }
  }

  // Local Fallback Heuristic
  function runLocalEmailEvaluation(emailData, threshold) {
    const text = `${emailData.subject}\n\n${emailData.body}`.toLowerCase();
    const threatKeywords = [
      { token: "click", weight: 2.34 },
      { token: "password", weight: 2.10 },
      { token: "verify", weight: 2.05 },
      { token: "urgent", weight: 1.95 },
      { token: "account", weight: 1.85 },
      { token: "wire transfer", weight: 2.20 },
      { token: "immediate", weight: 1.60 },
      { token: "expires", weight: 1.70 }
    ];

    let rawScore = 0;
    const detected = [];
    threatKeywords.forEach(kw => {
      if (text.includes(kw.token)) {
        rawScore += kw.weight;
        detected.push(kw);
      }
    });

    const threatProb = Math.min(99.4, Math.max(0.5, (rawScore / (rawScore + 2.5)) * 100));

    return {
      success: true,
      data: {
        threat_probability: threatProb,
        classification: threatProb >= (threshold * 100) ? "PHISHING / THREAT" : "BENIGN / SAFE",
        detected_threat_tokens: detected,
        suspicious_links: []
      }
    };
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  // Listen for popup messages
  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
      try {
        if (request.action === "EXTRACT_EMAIL_CONTENT") {
          const email = extractEmailContent();
          sendResponse({ success: email.hasEmail, data: email });
        } else if (request.action === "EXPAND_COMPANION") {
          expandCompanionDock();
          sendResponse({ success: true });
        }
      } catch (e) {
        sendResponse({ success: false, error: e.message });
      }
    });
  }

  // Run initialization when DOM is ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
