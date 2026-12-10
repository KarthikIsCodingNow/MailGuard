# MailGuard (TRACE-AI)

MailGuard is an email forensics and phishing analysis platform. It ingests raw `.eml` files or pasted message text, verifies sender authentication headers, reconstructs mail relay hops, scores message text with a scikit-learn classifier, detects lookalike domains, and optionally maps indicators of compromise into a Neo4j threat graph.

## Strengths & Core Capabilities

- **Multi-Layer Email Forensics (`backend/app/parsing`, `backend/app/forensics`)**:
  - Parses RFC 822 / MIME multi-part messages, attachments, headers (`From`, `Return-Path`, `Reply-To`, `Message-ID`), and embedded URLs.
  - Evaluates SPF, DKIM, and DMARC alignment to catch spoofed senders.
  - Reconstructs `Received:` header chains to trace relay hops, detect forged timestamps, and flag private-IP anomalies.
- **Lookalike & Typosquatting Detection (`backend/app/intelligence`)**:
  - Performs DNS resolution via `dnspython` and checks extracted domains for homoglyph substitution, punycode tricks, and Levenshtein distance typosquatting against trusted domains.
- **Tunable ML Evaluation Lab (`backend/app/ml` & `frontend/`)**:
  - Uses a TF-IDF (100,000-term vocabulary) + Logistic Regression classifier trained on the SpamAssassin corpus (`97.4%` accuracy, `0.993` ROC-AUC, `0.917` F1-score at threshold `0.50`).
  - Interactive Evaluation Lab lets analysts slide the decision threshold ($\tau$ from `0.05` to `0.95`) and inspect live confusion matrices, precision/recall tradeoffs, and ROC curves.
- **Multi-Signal Evidence Fusion (`backend/app/detection`)**:
  - Combines header authentication, relay anomalies, URL/domain risk, urgency/social-engineering cues, and ML probability into a single explainable verdict (`CLEAN`, `SUSPICIOUS`, or `MALICIOUS`).
- **Neo4j Threat Graph Correlation (`backend/app/graph`)**:
  - Links senders, domains, relay IPs, and URLs in Neo4j and exposes case subgraphs at `GET /cases/{case_id}/graph` to uncover shared phishing infrastructure.
- **Gmail / Outlook Chrome Extension (`extension/`)**:
  - Manifest V3 side-dock extension that reads the open email's sender, subject, and body and queries the backend for live verdict and cue highlighting inside Gmail or Outlook Web.

## Repository Structure

```text
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI server (/analyze, /api/evaluate, /api/analyze-text, /cases/{id}/graph)
│   │   ├── ingestion/       # .eml and raw text ingestion
│   │   ├── parsing/         # RFC 822 / MIME and URL extraction
│   │   ├── forensics/       # SPF/DKIM/DMARC and Received-chain reconstruction
│   │   ├── intelligence/    # DNS, IP, and lookalike domain checks
│   │   ├── ml/              # TF-IDF classifier and threshold evaluator
│   │   ├── detection/       # Signal fusion and risk verdict engine
│   │   └── graph/           # Neo4j persistence and case graph queries
│   └── datasets/            # Evaluation split samples
├── frontend/                # Evaluation Lab, Threat Playground, and Architecture UI
├── extension/               # Manifest V3 Chrome extension for Gmail/Outlook Web
├── api/                     # Serverless handlers for Vercel deployment
├── requirements.txt
└── vercel.json
```

## Running Locally

```bash
git clone https://github.com/KarthikIsCodingNow/MailGuard.git
cd MailGuard
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

If you want Neo4j graph correlation enabled, copy `backend/.env.example` to `backend/.env` and configure `NEO4J_URI`, `NEO4J_USERNAME`, and `NEO4J_PASSWORD`. The forensic analyzer, Threat Playground, and Evaluation Lab also run without Neo4j.

Start the FastAPI backend (which serves `frontend/` at `/`):

```bash
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

- Web UI: `http://localhost:8000`
- Interactive OpenAPI Docs: `http://localhost:8000/docs`

### Chrome Extension Setup

1. Open `chrome://extensions/` and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` directory.
3. With the backend running on `http://127.0.0.1:8000`, open any email in Gmail and click the TRACE-AI handle to scan it.
