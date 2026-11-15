# SHILD AI

> **"Think Before You Trust."**  
> *An AI-Powered Scam-Awareness & Digital Safety Command Center.*

---

## 🛡️ Product Vision

Every day, millions of digital citizens receive manipulative messages designed to induce panic, lure investments, or extort credentials. Traditional spam filters either silently quarantine messages or provide opaque, binary pass/fail scores that leave users vulnerable when an attack penetrates their inbox or arrives via SMS or WhatsApp.

**SHILD AI** shifts the digital safety paradigm from passive filtering to **cognitive defense and citizen empowerment**. 

### The Four-Stage Pipeline:
1. **DETECT:** Identifies telltale linguistic anomalies, brand spoofing cues, and lookalike domains without executing remote links.
2. **TRANSLATE:** Decodes foreign languages, regional dialects, and international social engineering lures using Gemma 4's deep multilingual corpus.
3. **EXPLAIN:** Deconstructs the underlying psychological manipulation tactics (artificial urgency, fear of legal/financial loss, authority impersonation, and pretexting).
4. **REPORT:** Prepares structured evidentiary dossiers and safety action checklists formatted for official authorities (FTC, IC3, and carrier shortcodes like 7726).

---

## 🏆 Hackathon Category: Best Use of Gemma 4

SHILD AI was engineered specifically for the **Best Use of Gemma 4** category. Gemma 4 is not a cosmetic marketing label—it powers every forensic inference in the core pipeline:

- **Model Identifier:** `gemma-4-26b-a4b-it` (Google Gemma 4 hosted open-weights Mixture-of-Experts model).
- **Nuanced Psychological Deconstruction:** Gemma 4's 26B MoE architecture (activating ~4B parameters per token) provides the semantic reasoning depth required to detect subtle emotional manipulation and pretexting that smaller or generic models miss.
- **Strict Zero-Substitution Guarantee:** Per hackathon integrity guidelines, SHILD AI explicitly verifies Gemma 4 availability. If unavailable, it reports the exact error and resolution steps rather than silently falling back to a Gemini model.
- **Deterministic Structured Output:** Leverages the official Google GenAI Python SDK (`google-genai`) with schema enforcement to output validated JSON containing risk levels, executive summaries, red flags, manipulation tactics, and defensive countermeasures.

---

## 🛠️ Technology Stack

- **Backend:** Python 3 Flask
- **Frontend:** Semantic HTML5, Custom Cybersecurity Command Center CSS3, Vanilla JavaScript (ES6+)
- **AI SDK:** Official Google GenAI Python SDK (`google-genai>=1.0.0`)
- **Model:** Google Gemma 4 (`gemma-4-26b-a4b-it`) accessed via Gemini Developer API
- **Environment Management:** `python-dotenv`
- **Validation:** Pydantic 2 schema validation
- **Architecture Philosophy:** Zero Node.js, zero npm, zero React, zero heavy build pipelines. Pure, lightning-fast native web standards.

---

## 🐍 Python Compatibility & Environment Setup

### Local Compatibility Assessment
- macOS includes system Python `3.9.6` at `/usr/bin/python3`.
- The project's dependencies (`flask`, `google-genai 1.47.0`, `python-dotenv`, and `pydantic 2.13.5`) have been verified and installed into the local virtual environment (`./venv`).

### Optional: Upgrading to Python 3.11/3.12 without Disrupting System Python
If you prefer running a modern Python release (e.g. 3.11 or 3.12) to avoid legacy Python 3.9 deprecation warnings, you can cleanly install it via Homebrew without altering macOS's default Python:

```bash
# 1. Install Python 3.11 via Homebrew (isolated in /opt/homebrew)
brew install python@3.11

# 2. Create a clean virtual environment using Python 3.11
/opt/homebrew/bin/python3.11 -m venv venv_py311

# 3. Activate the new virtual environment
source venv_py311/bin/activate

# 4. Install dependencies
pip install -r requirements.txt
```

---

## 🚀 Quickstart Guide

### 1. Clone & Navigate
```bash
cd /path/to/shild-ai
```

### 2. Configure Environment Secrets
Create a local `.env` file from `.env.example`:
```bash
cp .env.example .env
```
Open `.env` and add your Google Gemini / AI Studio API key:
```env
GEMINI_API_KEY=your_actual_api_key_here
GEMMA_MODEL=gemma-4-26b-a4b-it
PORT=5000
```
> **Security Note:** Never commit `.env` to Git. `.gitignore` is pre-configured to keep your API keys private.

### 3. Launch the Server
Using the pre-configured project virtual environment:
```bash
./venv/bin/python app.py
```
Or with an activated venv:
```bash
source venv/bin/activate
python app.py
```

### 4. Open the Command Center
Navigate your browser to:
```
http://127.0.0.1:5000
```

---

## 🧪 Testing Scenarios (Phase 1)

SHILD AI comes equipped with built-in, one-click attack vectors on the **Overview** dashboard:

1. **SMS Smishing (Chase Debit Card Freeze):**
   - High artificial urgency, lookalike authentication URL, account suspension threat.
2. **WhatsApp Task Scam (Multilingual Spanish):**
   - Fake YouTube video rating remote job offering $250–$600 USDT daily with an advance guarantee deposit.
3. **Email BEC (Executive CEO Urgent Gift Cards):**
   - Impersonation of executive leadership in a board meeting demanding confidential purchase of Apple gift card codes.

You can also paste any custom suspicious message into the **AI Scam Analyzer** console and click **"Analyze with Gemma 4"** (or press `Cmd/Ctrl + Enter`).

---

## 🔒 Security & Privacy Guarantees

1. **Zero Message Retention:** User message payloads are evaluated ephemerally in memory and never persisted to databases or disks.
2. **Operational Privacy:** Server logs record only metadata (channel, character count, timestamp). Sensitive message bodies are never written to standard output or log files.
3. **Zero Link Traversal:** SHILD AI treats all embedded URLs as hostile. It inspects domain strings lexically and semantically without sending HTTP requests or resolving DNS to hostile servers.
4. **XSS Protection & Sanitization:** All model outputs and user inputs are strictly escaped prior to DOM insertion.
5. **Defensive Headers:** Includes `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

---

## 🗺️ Product Roadmap

- **Phase 1 (Current):**
  - Modern Cybersecurity Command Center
  - Overview Dashboard with 4-Stage Methodology & Interactive Threat Samples
  - Live AI Scam Analyzer with Gemma 4 Structured Inference
  - Real-time Risk Gauge, Tactic Extraction, and Defensive Action Checklists
- **Phase 2 (Coming Next):**
  - **Language Intelligence:** Dialect and cross-border colloquial scam vector translation.
  - **Smart Reporter:** Automated generation of formal FTC / FBI IC3 / 7726 carrier incident dossiers.
- **Phase 3 (Coming Next):**
  - **Scam Simulation Lab:** Interactive adversarial training scenarios in a safe sandbox.

---

© 2026 SHILD AI. Built for the Google Gemma 4 Hackathon. Think Before You Trust.
