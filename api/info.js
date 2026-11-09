module.exports = (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  if (req.method === "OPTIONS") return res.status(200).end();

  res.status(200).json({
    project: "TRACE-AI",
    status: "running",
    version: "0.2.0",
    components: {
      ml_engine: "TRACE-AI Hybrid Classifier",
      forensics: "RFC 822 & Auth Analyzer",
      domain_intelligence: "Levenshtein & Homoglyphs",
      threat_correlation: "IOC Matrix"
    }
  });
};

