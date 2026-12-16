/**
 * TRACE-AI BROWSER EXTENSION • BACKGROUND SERVICE WORKER (MANIFEST V3)
 * Handles API proxying, webmail message passing, context menus, and offline heuristics.
 */

// Install listener & context menus
chrome.runtime.onInstalled.addListener(() => {
  console.log("[TRACE-AI] Background Service Worker Initialized.");

  if (chrome.contextMenus) {
    chrome.contextMenus.create({
      id: "trace-ai-scan-selection",
      title: "Inspect selection with TRACE-AI ML",
      contexts: ["selection"]
    });
    chrome.contextMenus.create({
      id: "trace-ai-scan-link",
      title: "Check link homoglyphs with TRACE-AI",
      contexts: ["link"]
    });
  }
});

// Handle Context Menu clicks
if (chrome.contextMenus) {
  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    if (info.menuItemId === "trace-ai-scan-selection" && info.selectionText) {
      // Analyze selected text
      const result = await analyzeTextWithBackend(info.selectionText, 0.50, "https://mailguard-v1.vercel.app");
      const title = result.is_threat ? "⚠️ TRACE-AI Phishing Warning!" : "✓ TRACE-AI: Authentic Content";
      const message = `Threat Probability: ${result.threat_probability.toFixed(1)}% (${result.classification})`;

      if (chrome.notifications) {
        chrome.notifications.create({
          type: "basic",
          iconUrl: "icons/icon128.png",
          title,
          message
        });
      }
    } else if (info.menuItemId === "trace-ai-scan-link" && info.linkUrl) {
      const url = info.linkUrl;
      const result = await checkDomainWithBackend(url, "https://mailguard-v1.vercel.app");
      const title = result.is_suspicious ? "⚠️ TRACE-AI Suspicious Domain!" : "✓ TRACE-AI: Safe Domain";
      const message = `${url.substring(0, 40)}... (Risk: ${result.risk_score}%)`;

      if (chrome.notifications) {
        chrome.notifications.create({
          type: "basic",
          iconUrl: "icons/icon128.png",
          title,
          message
        });
      }
    }
  });
}

// Handle messages from Content Scripts
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "ANALYZE_EMAIL_TEXT") {
    handleEmailAnalysis(request).then(sendResponse).catch(err => {
      sendResponse({ success: false, error: err.message });
    });
    return true; // Keep channel open for async response
  }
});

async function handleEmailAnalysis(req) {
  const backendUrl = req.backendUrl || "https://mailguard-v1.vercel.app";
  const threshold = typeof req.threshold === "number" ? req.threshold : 0.50;
  const text = req.text || "";
  const links = req.links || [];

  let mlResult = null;
  let suspiciousLinks = [];

  // 1. Call Backend ML predict
  try {
    const res = await fetch(`${backendUrl}/api/ml/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, threshold })
    });
    if (res.ok) {
      mlResult = await res.json();
    }
  } catch (err) {
    console.log("[TRACE-AI] Backend ML call failed, fallback to local:", err.message);
  }

  // 2. Fallback if backend was unreachable
  if (!mlResult) {
    mlResult = runLocalHeuristic(text, threshold);
  }

  // 3. Inspect URLs for lookalikes / homoglyphs
  for (const url of links.slice(0, 5)) {
    try {
      const domain = extractDomain(url);
      const res = await fetch(`${backendUrl}/api/intelligence/analyze-domain-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain, url })
      });
      if (res.ok) {
        const dData = await res.json();
        if (dData.is_suspicious || dData.risk_score >= 40) {
          suspiciousLinks.push({
            url,
            domain,
            reason: `Lookalike / Typosquatting targeting ${dData.target_brand || 'Brand'}`
          });
        }
      }
    } catch (e) {
      // Local check
      const d = extractDomain(url);
      if (d.includes("0") || d.includes("security") || d.includes("verify") || d.includes("login")) {
        suspiciousLinks.push({
          url,
          domain: d,
          reason: "Suspicious lookalike pattern or credential keywords"
        });
      }
    }
  }

  // If suspicious links were found, elevate threat probability
  if (suspiciousLinks.length > 0 && mlResult.threat_probability < 75) {
    mlResult.threat_probability = Math.min(99.0, mlResult.threat_probability + 25.0);
    mlResult.classification = "CRITICAL THREAT / PHISHING";
    mlResult.is_threat = true;
  }

  mlResult.suspicious_links = suspiciousLinks;

  return {
    success: true,
    data: mlResult
  };
}

async function analyzeTextWithBackend(text, threshold, backendUrl) {
  try {
    const res = await fetch(`${backendUrl}/api/ml/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, threshold })
    });
    if (res.ok) return await res.json();
  } catch (e) {}
  return runLocalHeuristic(text, threshold);
}

async function checkDomainWithBackend(url, backendUrl) {
  const domain = extractDomain(url);
  try {
    const res = await fetch(`${backendUrl}/api/intelligence/analyze-domain-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain, url })
    });
    if (res.ok) return await res.json();
  } catch (e) {}
  return {
    is_suspicious: domain.includes("0") || domain.includes("verify"),
    risk_score: domain.includes("0") ? 80 : 20
  };
}

function extractDomain(url) {
  try {
    const parsed = new URL(url.startsWith("http") ? url : `https://${url}`);
    return parsed.hostname;
  } catch (e) {
    return url.replace(/^https?:\/\//, "").split("/")[0];
  }
}

function runLocalHeuristic(text, threshold) {
  const lower = text.toLowerCase();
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
    if (lower.includes(kw.token)) {
      rawScore += kw.weight;
      detected.push(kw);
    }
  });

  const threatProb = Math.min(99.4, Math.max(0.5, (rawScore / (rawScore + 2.5)) * 100));

  return {
    threat_probability: threatProb,
    classification: threatProb >= (threshold * 100) ? "PHISHING / THREAT" : "BENIGN / SAFE",
    is_threat: threatProb >= (threshold * 100),
    detected_threat_tokens: detected
  };
}
