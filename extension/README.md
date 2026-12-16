# TRACE-AI • Browser Extension (Manifest V3)
## Real-Time Email Threat Defense, Homoglyph Analysis & Webmail Shield

This extension brings the **TRACE-AI / MAILGUARD** Machine Learning and Threat Defense platform directly into your daily webmail workflow (supporting **Gmail**, **Outlook Web**, and general web browsing).

---

## 🚀 How to Install & Load in 30 Seconds

### Step 1: Open Extension Management in Your Browser
- **Google Chrome**: Navigate to `chrome://extensions/`
- **Brave Browser**: Navigate to `brave://extensions/`
- **Microsoft Edge**: Navigate to `edge://extensions/`

### Step 2: Enable Developer Mode
- In the top-right corner of the Extensions page, toggle the switch labeled **"Developer mode"** to **ON**.

### Step 3: Load the Extension
- Click the button labeled **"Load unpacked"** in the top-left toolbar.
- Select the `extension/` folder located at:
  ```
  /Users/karthikeyaganugula/Downloads/Projects/MAILGUARD/extension
  ```
  *(Or if you downloaded `trace-ai-extension.zip`, unzip it first and select the unzipped directory).*

🎉 **Done!** The **TRACE-AI** shield icon will appear in your browser extensions toolbar. Pin it for quick access!

---

## 🛡️ Key Features

1. **Inline Webmail Threat Banners (Gmail & Outlook)**:
   - As soon as you open an email in Gmail (`mail.google.com`) or Outlook Web, TRACE-AI analyzes the subject, sender, body text, and links.
   - An inline **Bauhaus Threat Banner** appears above the message:
     - 🔴 **CRITICAL THREAT / PHISHING**: Alerts you to urgent credential requests, account expirations, and wire transfers.
     - 🟡 **SCAM LIKELY**: Warns about deceptive sender names and urgency tactics.
     - 🔵 **VERIFIED AUTHENTIC**: Confirms low threat probability and authentic communication.
   - Any links in the email with homoglyph/typosquatting tricks (e.g. `micros0ft.com`) are highlighted with warning outlines.

2. **Handheld Bauhaus Popup Workbench**:
   - Click the extension icon in the toolbar:
     - **Webmail Tab**: One-click manual scan of the current tab.
     - **Quick ML Tab**: Instant text vectorization with specimens (*O365 Credential Harvest*, *CEO Wire Transfer*, *Safe Digest*).
     - **Lookalike Tab**: Homoglyph and typosquatting inspector.
     - **Config Tab**: Set your backend URL (`https://mailguard-v1.vercel.app` or `http://localhost:8000`) and adjust the sensitivity threshold ($\tau$).

3. **Offline Heuristic Fallback**:
   - If your local backend server is temporarily stopped, the extension seamlessly switches to built-in client-side regex and homoglyph defense so you're always protected.
