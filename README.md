# MailGuard

**Live Deployment:** [mailguard-v1.vercel.app](https://mailguard-v1.vercel.app)

Email forensics, phishing detection, and ML evaluation platform built with FastAPI, scikit-learn, Neo4j, and a Manifest V3 Chrome extension.

MailGuard inspects raw `.eml` files or pasted email text across multiple layers: RFC 822/MIME parsing, SPF/DKIM/DMARC authentication checks, `Received` hop reconstruction, lookalike domain detection, NLP social-engineering heuristics, and a TF-IDF + Logistic Regression classifier.

---

## Features

- **Email & Header Forensics (`backend/app/parsing`, `backend/app/forensics`)**
  - Parses RFC 822 / MIME multi-part messages, headers (`From`, `Return-Path`, `Reply-To`, `Message-ID`), attachments, and embedded URLs.
  - Checks SPF, DKIM, and DMARC alignment to spot spoofed senders.
  - Reconstructs `Received:` header chains to trace mail relay hops and flag private-IP or timestamp anomalies.
- **Domain, URL & Lookalike Analysis (`backend/app/intelligence`, `backend/app/detection`)**
  - Resolves DNS records with `dnspython` and inspects domains for homoglyph substitutions (`0` for `o`, `1` for `l`), punycode tricks, and Levenshtein distance typosquatting against known brands.
  - Scans text for urgency, credential harvesting, financial pressure, and executive impersonation cues.
- **ML Evaluation Lab (`backend/app/ml`, `frontend/`)**
  - TF-IDF + Logistic Regression classifier trained on the SpamAssassin corpus (`3,303` emails; `97.4%` accuracy, `0.917` F1-score, `0.993` ROC-AUC at `0.50` threshold).
  - Interactive web UI to adjust the decision threshold (`0.05` to `0.95`) and inspect live confusion matrices, ROC/PR curves, and top weighted spam/ham tokens.
- **Evidence Fusion & Risk Scoring (`backend/app/detection`)**
  - Combines forensic, NLP, lookalike, authentication, and ML signals into an explainable risk score and verdict (`LOW`, `MEDIUM`, or `HIGH`).
- **Neo4j Threat Graph (`backend/app/graph`)**
  - Optionally stores senders, domains, relay IPs, and URLs in Neo4j and exposes case subgraphs at `GET /cases/{case_id}/graph`.
- **Chrome Extension for Gmail & Outlook Web (`extension/`)**
  - Manifest V3 side-dock extension that reads the open message's sender, subject, body, and links and queries the backend (with an offline heuristic fallback if the backend is stopped).

---

## Project Layout

```text
MailGuard/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI app and static frontend serving
│   │   ├── ingestion/           # .eml and raw email loading
│   │   ├── parsing/             # MIME, header, and URL extraction
│   │   ├── forensics/           # SPF/DKIM/DMARC and Received-chain analysis
│   │   ├── intelligence/        # DNS, IP, URL, and NLP threat cues
│   │   ├── detection/           # Feature extraction, lookalike detection, risk fusion
│   │   ├── ml/                  # TF-IDF model, training scripts, threshold evaluator
│   │   └── graph/               # Neo4j client and IOC correlation
│   ├── datasets/processed/      # Labeled SpamAssassin CSV dataset
│   └── .env.example             # Optional Neo4j configuration template
├── frontend/                    # Web UI (HTML, CSS, vanilla JS)
├── extension/                   # Manifest V3 Chrome extension
├── api/                         # Lightweight Node.js serverless handlers for Vercel
├── requirements.txt             # Python dependencies
├── package.json                 # Node scripts for Vercel static + API build
└── vercel.json                  # Vercel outputDirectory, CORS headers, and rewrites
```

---

## Running Locally

### 1. Clone and set up Python environment

```bash
git clone https://github.com/KarthikIsCodingNow/MailGuard.git
cd MailGuard

python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Optional: Configure Neo4j

If you have a local or remote Neo4j instance and want graph correlation enabled:

```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env`:

```env
NEO4J_URI=bolt://localhost:7687
NEO4J_USERNAME=neo4j
NEO4J_PASSWORD=your_password
```

The Evaluation Lab, Threat Scanner, `.eml` analyzer, and Chrome extension all work without Neo4j.

### 3. Start the server

```bash
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

- Web UI: `http://localhost:8000`
- Swagger API Docs: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/health`

---

## Chrome Extension (Gmail / Outlook Web)

You can download the pre-packaged extension directly from [mailguard-v1.vercel.app](https://mailguard-v1.vercel.app) (`mailguard-extension.zip`) or load `extension/` directly from this repository:

1. Download and unzip `mailguard-extension.zip` (or clone the repo and use `extension/`).
2. Open `chrome://extensions/` in Google Chrome and enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder.
4. By default, the extension connects to `https://mailguard-v1.vercel.app` (you can switch it to `http://localhost:8000` in the extension's **Config** tab if running locally).
5. Open [Gmail](https://mail.google.com), click any email, and open the **TRACE-AI** tab on the left edge of the page or click the extension icon in the toolbar.

---

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the web UI (`frontend/index.html`) |
| `GET` | `/health` | Backend health, ML availability, and Neo4j status |
| `GET` | `/api/info` | Service metadata and active components |
| `GET` | `/api/evaluate?threshold=0.50` | Evaluation metrics, confusion matrix, and ROC/PR data |
| `POST` | `/api/analyze-text` | Full text, NLP, lookalike, and ML risk analysis |
| `POST` | `/api/ml/predict` | Text classification endpoint used by the Chrome extension |
| `POST` | `/api/intelligence/analyze-domain-url` | Lookalike and homoglyph domain check |
| `POST` | `/analyze` | Upload and analyze a raw `.eml` file |
| `GET` | `/cases/{case_id}/graph` | Retrieve Neo4j IOC subgraph for a case |

---

## Vercel Deployment

The repository includes `vercel.json`, `package.json`, `.vercelignore`, and Node.js serverless handlers in `api/` so the frontend and interactive scanner can be hosted on Vercel without hitting Python ML bundle size limits:

- `outputDirectory` is set to `frontend/` in `vercel.json`.
- `api/` provides serverless endpoints for `/api/info`, `/api/evaluate`, `/api/analyze-text`, `/api/ml/predict`, and `/api/intelligence/analyze-domain-url`.
- `backend/` is excluded from Vercel builds via `.vercelignore`; run `backend/` locally or on a Python host if you need full `.eml` MIME/DNS/Neo4j forensics.
