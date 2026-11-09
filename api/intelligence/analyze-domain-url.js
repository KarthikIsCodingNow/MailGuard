module.exports = (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(200).end();

  const bodyData = req.body || {};
  let target = (bodyData.domain || bodyData.url || "").toLowerCase().trim();
  if (target.includes("://")) target = target.split("://")[1];
  if (target.includes("/")) target = target.split("/")[0];

  const brandPatterns = [
    { brand: "microsoft", regex: /micros[0o]ft/ },
    { brand: "google", regex: /g[0o]{2}g[1l]e/ },
    { brand: "paypal", regex: /paypa[1l]/ },
    { brand: "apple", regex: /app[1l]e/ },
    { brand: "amazon", regex: /arnazon/ }
  ];

  let isLookalike = false;
  let targetBrand = "";

  for (const b of brandPatterns) {
    if (b.regex.test(target) && !target.endsWith(`.${b.brand}.com`) && target !== `${b.brand}.com`) {
      isLookalike = true;
      targetBrand = b.brand;
      break;
    }
  }

  res.status(200).json({
    is_suspicious: isLookalike,
    risk_score: isLookalike ? 85 : 15,
    target_brand: targetBrand || "Enterprise Brand",
    similarity: isLookalike ? 100 : 0
  });
};

