module.exports = (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(200).end();

  const bodyData = req.body || {};
  const sender = bodyData.sender || "";
  const subject = bodyData.subject || "";
  const body = bodyData.body || "";
  const threshold = bodyData.threshold || 0.50;

  const fullText = `${subject} ${body}`.toLowerCase();

  // Linguistic Cues
  const urgencyMatches = fullText.match(/urgent|immediately|asap|within \d+|action required|expires?|deadline|today/gi) || [];
  const credsMatches = fullText.match(/password|verify|credential|login|authenticate|update your account/gi) || [];
  const threatMatches = fullText.match(/suspend|terminate|deactivat|legal action|unauthorized|penalty|restriction/gi) || [];
  const financeMatches = fullText.match(/wire transfer|bank|invoice|\$\d+|payment|remittance|funds/gi) || [];

  // Lookalike Brand Check
  const lookalikePattern = /micros0ft|paypa1|goog1e|arnazon|app1e|chase-security/i;
  const isLookalike = lookalikePattern.test(sender) || lookalikePattern.test(fullText);

  const signals = [];
  if (urgencyMatches.length > 0) {
    signals.push({ type: "danger", text: `🚨 Urgency language detected (${urgencyMatches.length} signals)` });
  }
  if (credsMatches.length > 0) {
    signals.push({ type: "danger", text: `🔑 Credential harvesting signals detected (${credsMatches.length} signals)` });
  }
  if (threatMatches.length > 0) {
    signals.push({ type: "danger", text: `⚠️ Threat / penalty language detected (${threatMatches.length} signals)` });
  }
  if (financeMatches.length > 0) {
    signals.push({ type: "danger", text: `💰 Financial pressure / transaction language (${financeMatches.length} signals)` });
  }
  if (isLookalike) {
    signals.push({ type: "danger", text: "🚨 Lookalike domain: brand homoglyph impersonation detected" });
  }

  // Calculate composite risk score
  let forensicsScore = (urgencyMatches.length * 15) + (credsMatches.length * 15) + (threatMatches.length * 15);
  let nlpScore = (urgencyMatches.length * 20) + (credsMatches.length * 25) + (financeMatches.length * 20);
  let lookalikeScore = isLookalike ? 85 : 0;
  let authScore = isLookalike ? 60 : 0;
  let mlScore = Math.min(99, Math.max(5, (signals.length * 22) + (isLookalike ? 25 : 0)));

  let fusedScore = (
    forensicsScore * 0.225 +
    nlpScore * 0.180 +
    lookalikeScore * 0.135 +
    authScore * 0.135 +
    mlScore * 0.100
  );

  const activeSources = [
    forensicsScore >= 40,
    nlpScore >= 40,
    lookalikeScore >= 50,
    mlScore >= 50
  ].filter(Boolean).length;

  if (activeSources >= 3) fusedScore += 15;
  fusedScore = Math.min(100, Math.max(0, fusedScore));

  if (signals.length === 0) {
    signals.push({ type: "success", text: "✅ Clean Email: No psychological pressure or threat signals found" });
    fusedScore = 12;
    mlScore = 8;
  }

  let level = "LOW";
  let badgeClass = "level-low";
  let classification = "BENIGN / HAM";

  if (fusedScore >= 70) {
    level = "HIGH";
    badgeClass = "level-high";
    classification = "PHISHING / MALICIOUS";
  } else if (fusedScore >= 40) {
    level = "MEDIUM";
    badgeClass = "level-medium";
    classification = "SUSPICIOUS / SPAM";
  }

  res.status(200).json({
    score: Math.round(fusedScore),
    level,
    badgeClass,
    classification,
    mlProb: Math.round(mlScore * 10) / 10,
    criticalCount: activeSources,
    forensics: Math.round(Math.min(100, forensicsScore)),
    nlp: Math.round(Math.min(100, nlpScore)),
    lookalike: Math.round(lookalikeScore),
    auth: Math.round(authScore),
    ml: Math.round(mlScore),
    attach: 0,
    signals
  });
};

