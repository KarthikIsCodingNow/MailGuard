module.exports = (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(200).end();

  const bodyData = req.body || {};
  const text = (bodyData.text || "").toLowerCase();
  const threshold = bodyData.threshold || 0.50;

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
  const is_threat = threatProb >= (threshold * 100);

  res.status(200).json({
    threat_probability: Math.round(threatProb * 10) / 10,
    classification: threatProb >= 70 ? "CRITICAL THREAT / PHISHING" : (threatProb >= 40 ? "SUSPICIOUS / SPAM" : "BENIGN / SAFE"),
    is_threat,
    detected_threat_tokens: detected
  });
};

