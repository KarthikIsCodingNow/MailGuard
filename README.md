# MailGuard (TRACE-AI)

MailGuard is an email forensics and phishing analysis platform. It parses raw `.eml` files or pasted email text, inspects authentication headers and mail relay hops, scores message content with a scikit-learn TF-IDF classifier, flags lookalike domains, and optionally maps indicators into Neo4j.

## Pipeline Overview

1. **Ingestion & MIME Parsing (`backend/app/ingestion`, `backend/app/parsing`)**: Extracts headers (`From`, `Return-Path`, `Reply-To`, `Message-ID`), body text, attachments, and embedded URLs.
2. **Header Forensics (`backend/app/forensics`)**: Checks SPF, DKIM, and DMARC alignment and reconstructs `Received:` relay hops to surface forged paths or private-IP anomalies.
3. **Domain & URL Intelligence (`backend/app/intelligence`)**: Runs DNS lookups via `dnspython` and checks for punycode/homoglyph or Levenshtein typosquatting domains.
4. **Text Classification (`backend/app/ml`)**: Evaluates subject and body text using a TF-IDF (100k vocabulary) + Logistic Regression model trained on the SpamAssassin corpus (`97.4%` accuracy, `0.993` ROC-AUC at threshold `0.50`).
5. **Graph Correlation (`backend/app/graph`)**: Optionally stores senders, domains, relay IPs, and URLs in Neo4j and serves case graphs at `/cases/{case_id}/graph`.

## Repository Structure

```text
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI app, /analyze, /api/evaluate, /api/analyze-text
│   │   ├── ingestion/       # .eml and raw email loaders
│   │   ├── parsing/         # RFC 822 / MIME and URL extractors
│   │   ├── forensics/       # SPF/DKIM/DMARC and Received-chain analysis
│   │   ├── intelligence/    # DNS, IP, and lookalike domain checks
│   │   ├── ml/              # TF-IDF classifier and threshold evaluator
│   │   ├── detection/       # Signal fusion and verdict scoring
│   │   └── graph/           # Neo4j persistence and case graph queries
│   └── datasets/            # Evaluation samples
├── frontend/                # Evaluation Lab, Threat Playground, and Architecture UI
├── extension/               # Manifest V3 Chrome extension for Gmail/Outlook Web
├── api/                     # Serverless endpoints for Vercel deployment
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

If you want Neo4j graph correlation, copy `backend/.env.example` to `backend/.env` and set `NEO4J_URI`, `NEO4J_USERNAME`, and `NEO4J_PASSWORD`. The forensic analyzer and ML evaluation lab also work without Neo4j running.

Start the backend (which also serves `frontend/` at `/`):

```bash
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

- Web UI: `http://localhost:8000`
- OpenAPI docs: `http://localhost:8000/docs`

### Chrome Extension

1. Go to `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and choose the `extension/` folder.
3. With the backend running on `http://127.0.0.1:8000`, open an email in Gmail and use the TRACE-AI sidebar handle to scan the active message.
