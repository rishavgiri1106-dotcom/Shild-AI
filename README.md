# SHILD AI — Think Before You Trust.

> **An AI-powered cognitive defense and scam deconstruction command center powered by Google Gemma 4 (`gemma-4-26b-a4b-it`).**

---

## Overview & The Problem

Digital communication channels—SMS, WhatsApp, email, and social messaging—are inundated with sophisticated social engineering attacks. Threat actors exploit emotional vulnerabilities: artificial panic over suspended bank accounts, fake cryptocurrency investment tasks, executive impersonation (Business Email Compromise), and vernacular urgency targeted at non-native speakers.

Traditional security tools rely primarily on passive filtering: they silently quarantine messages or assign binary "spam" scores without explaining the threat. When a deceptive message slips past these filters, users are left unprepared to recognize the manipulation tactics at play.

**SHILD AI** shifts the digital safety paradigm from passive filtering to **cognitive defense**. Rather than acting as a black box, SHILD AI deconstructs incoming threats in real time. It identifies deceptive psychological triggers, validates embedded technical entities (links, phone numbers, OTPs, transaction IDs), decodes regional dialect manipulation, and equips users with clear, actionable defensive countermeasures.

---

## How SHILD AI Works: High-Level Architecture

SHILD AI operates as a dual-pipeline analysis system powered by Google Gemma 4 (`gemma-4-26b-a4b-it`) and a deterministic entity validation layer:

```text
                      +---------------------------------------+
                      |       Untrusted Input Payload         |
                      |   (SMS / WhatsApp / Email / Other)    |
                      +-------------------+-------------------+
                                          |
                                          v
                      +---------------------------------------+
                      |   Security Sanitization & Isolation   |
                      | (Zero Link Traversal, Length Checks)  |
                      +-------------------+-------------------+
                                          |
                +-------------------------+-------------------------+
                |                                                   |
                v                                                   v
   [ Pipeline 1: Core Analyzer ]                       [ Pipeline 2: Language Intel ]
   +-----------------------------+                     +-----------------------------+
   | POST /api/analyze           |                     | POST /api/language-intel    |
   |                             |                     |                             |
   | * Structured Scam Analysis  |                     | * Dialect & Language Detect |
   | * Risk Gauge (Low/Med/High) |                     | * Faithful English Transl.  |
   | * Psychological Tactics     |                     | * Deterministic Entity Check|
   | * Red Flag Indicators       |                     | * Threat Phrasing Breakdown |
   | * Defensive Recommendations |                     | * Cross-Layer Discrepancy   |
   +--------------+--------------+                     +--------------+--------------+
                  |                                                   |
                  +-------------------------+-------------------------+
                                            |
                                            v
                      +---------------------------------------+
                      |     Unified Cyber Command Center      |
                      |   (Dual-Column Desktop View / Mobile) |
                      +---------------------------------------+
```

### Dual-Pipeline Workflow:
1. **Pipeline 1 — Core Scam Analysis (`POST /api/analyze`):**  
   Evaluates the message against cybersecurity threat models to extract risk ratings, red flags, underlying psychological manipulation tactics (urgency, authority, scarcity, fear), and defensive action checklists.
2. **Pipeline 2 — Multilingual Language Intelligence (`POST /api/language-intel`):**  
   Runs in parallel with failure isolation. It detects the language/dialect, generates a faithful forensic English translation, verifies entity preservation, and explains dialectal threat phrasing.
3. **Cross-Layer Discrepancy Check:**  
   If Pipeline 1 assigns a "Low Risk" rating to an unfamiliar language message, but Pipeline 2 uncovers coercive phrasing or high-pressure dialect markers, SHILD AI flags a cross-layer discrepancy alert to prevent deceptive false-negative classifications.

---

## Core Capabilities

### 1. Phase 1 — Core Scam Analyzer
- **Model:** Google Gemma 4 (`gemma-4-26b-a4b-it`) accessed via the Google GenAI Python SDK (`google-genai`).
- **Structured JSON Deconstruction:** Leverages Gemma 4's 26B open-weights Mixture-of-Experts (MoE) architecture to generate validated JSON containing:
  - **Risk Rating:** Categorized as `Low`, `Medium`, or `High` with visual cyber gauge indicators.
  - **Executive Summary:** Plain-language forensic assessment of the threat.
  - **Red Flags:** Granular indicators such as lookalike domains, suspension threats, or unusual payment methods.
  - **Manipulation Tactics:** Identification of social engineering tactics (pretexting, artificial urgency, authority spoofing, financial FOMO).
  - **Recommended Actions:** Concrete next steps (e.g., verifying through official channels, forwarding to carrier shortcode `7726`, reporting to IC3).

### 2. Phase 2 — Multilingual Threat Intelligence
- **Dialect & Slang Threat Mapping:** Identifies regional idioms, slang, and dialect markers across English, Hindi, Hinglish, Spanish, and mixed-language messages.
- **Faithful English Translation:** Produces a side-by-side English translation that preserves the original coercive tone and conversational nuance.
- **Cross-Lingual Threat Phrasing:** Isolates high-risk phrases, provides English equivalents, and explains the deceptive psychology behind each phrase.
- **Native English Optimization:** When input is identified as native English, redundant translation cards are omitted cleanly to present a streamlined single-column forensic breakdown.

### 3. Deterministic Entity Integrity Validation (`entity_validator.py`)
LLM translations can occasionally alter or drop critical security artifacts. SHILD AI introduces a conservative, deterministic validation engine that inspects text before and after translation:
- **Monitored Entity Types:**
  - **URLs & Domains:** Phishing links, IP addresses, subdomains, and tracking parameters.
  - **Phone Numbers:** Formatted customer support numbers and spoofed callback lines.
  - **Monetary Amounts & Ranges:** Currency values (e.g., `$250–$600 USDT`, `₹5,000`, `€100`).
  - **One-Time Passwords (OTPs):** Verification codes, PINs, and authentication tokens.
  - **Transaction & Reference IDs:** UPI IDs, wire transfer references, UTR numbers.
- **Integrity Status:** Evaluates each entity as `preserved`, `modified`, or `omitted`.
- **Accurate Scope:** Entity validation is a deterministic verification layer to flag discrepancies—it does not alter raw evidence or claim to eliminate all AI hallucinations.

---

## Supported Channels & Tested Scenarios

### Supported Channels
The analyzer interface provides dedicated channel modes with tailored security guidance:
- **SMS:** Evaluates smishing lures, character-constrained urgency, and short-link vectors.
- **WhatsApp:** Deconstructs task scams, advance-fee recruitment fraud, and international country codes.
- **Email:** Identifies Business Email Compromise (BEC), executive impersonation, and gift-card purchase pretexts.
- **Other:** General-purpose analysis for social media DMs, messaging platforms, and forum posts.

### Validated Threat Scenarios
SHILD AI includes pre-loaded, one-click test samples on the Command Center overview:
- **Chase Debit Card Freeze (SMS — English):** High-urgency card suspension smishing with lookalike domain.
- **Remote Video Rating Job (WhatsApp — Spanish):** Advance-fee USDT cryptocurrency task scam with Telegram recruiter redirect.
- **Emergency Board Negotiation (Email — English):** Executive CEO gift card fraud requesting scratched code images.
- **UPI Banking Block (SMS — Hindi/Devanagari):** Credential harvesting scam claiming immediate account freeze.
- **KYC Update Warning (SMS — Hinglish):** Latin-script colloquial Indian English/Hindi hybrid demanding immediate APK/app download.

---

## Technology Stack

SHILD AI is engineered using native web standards and a stateless, modular Python backend:

| Layer | Technologies & Dependencies | Purpose |
| :--- | :--- | :--- |
| **Backend Core** | Python 3.9+, Flask (`>=3.0.0,<4.0.0`) | Lightweight web application server and REST API routing |
| **AI Inference** | Google GenAI SDK (`google-genai>=1.0.0,<2.0.0`), Gemma 4 (`gemma-4-26b-a4b-it`) | MoE semantic reasoning, structured threat extraction, and multilingual deconstruction |
| **Validation & Schemas** | Pydantic 2 (`pydantic>=2.0`) | Schema enforcement for API request/response validation |
| **Entity Engine** | Python Standard Library (`re`, `enum`, `typing`) | Deterministic regex extraction and entity preservation verification |
| **Config & Secrets** | `python-dotenv>=1.0.0,<2.0.0` | Local environment variable management (`.env`) |
| **Frontend** | HTML5, Vanilla JavaScript (ES6+), Modern CSS3 | Responsive Cyber Command Center UI (zero npm, zero React, zero build steps) |
| **Persistence** | None (Stateless In-Memory) | Messages are processed ephemerally; no database or SQLite storage is used |

---

## Local Setup & Installation

Follow these steps to run SHILD AI locally:

### 1. Prerequisites
- Python 3.9 or newer (tested with Python 3.9, 3.11, and 3.12).
- A Google Gemini / AI Studio API key with access to Gemma 4 models ([Get an API key](https://aistudio.google.com/apikey)).
- Git installed on your system.

### 2. Clone the Repository
```bash
git clone https://github.com/rishavgiri1106-dotcom/Shild-AI.git
cd Shild-AI
```

### 3. Create and Activate a Virtual Environment
```bash
# macOS / Linux:
python3 -m venv venv
source venv/bin/activate

# Windows (Command Prompt):
python -m venv venv
venv\Scripts\activate.bat

# Windows (PowerShell):
python -m venv venv
venv\Scripts\Activate.ps1
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```

### 5. Configure Environment Variables
Copy `.env.example` to create your local `.env` file:
```bash
cp .env.example .env
```
Open `.env` in any text editor and supply your API key:
```env
# SHILD AI Environment Variables
GEMINI_API_KEY=your_gemini_api_key_here
GEMMA_MODEL=gemma-4-26b-a4b-it
PORT=5000
```
*(Note: Never commit `.env` or real API keys to version control. `.gitignore` is pre-configured to keep secrets private.)*

### 6. Start the Server
```bash
python app.py
```
The terminal will display the active server address:
```text
========================================================
  SHILD AI - Think Before You Trust
  Powered by Google Gemma 4 (gemma-4-26b-a4b-it)
  Server starting on: http://127.0.0.1:5000
========================================================
```

### 7. Open the Command Center
Open your web browser and navigate to:
```
http://127.0.0.1:5000
```

---

## Verification & Testing Overview

SHILD AI enforces a multi-tier verification process:

### 1. Automated Test Suites
- **Backend Unit & Schema Tests (`unittest`):**  
  96 tests covering entity extraction, regex edge cases, Pydantic schemas, language detection handling, API error descriptors, and bounded retry mechanics.
  ```bash
  python -m unittest test_entity_validator.py test_language_intel_api.py
  ```
- **Frontend Direct Execution Suite (`JavaScriptCore`):**  
  76 browser-free DOM tests validating channel switching, input sanitization, error rendering, English card single-column display, and discrepancy notifications.
- **Syntax Compilation:**  
  All Python modules pass syntax checks via `py_compile`:
  ```bash
  python -m py_compile app.py entity_validator.py language_intel_schemas.py language_intel_service.py test_entity_validator.py test_language_intel_api.py
  ```

### 2. Manual Synthetic Scenario Testing
- Evaluated against a rigorous 13-scenario test matrix consisting of:
  - **6 Legitimate Baseline Messages:** Verifying low false-positive behavior on authentic transaction receipts, standard login OTPs, automated delivery updates, and routine appointment reminders.
  - **7 Synthetic Scam Scenarios:** Deconstructing sophisticated social engineering attacks across SMS, WhatsApp, Email, and Other channels spanning English, Hinglish, Devanagari Hindi, and Spanish (smishing lures, task scams, executive BEC fraud, UPI account suspensions, and crypto advance-fee pretexts).
- **Testing Integrity Note:** Automated tests verify code logic, schema integrity, and error boundaries; they do not represent statistical guarantees of detection accuracy against all novel real-world social engineering variants.

---

## Security & Privacy Considerations

SHILD AI was designed with a defensive, privacy-first posture:

1. **Zero Link Traversal:**  
   URLs contained in messages are treated as hostile artifacts. SHILD AI analyzes domain strings and query structures lexically and semantically—it never executes HTTP requests, downloads payloads, or resolves DNS against suspect URLs.
2. **Ephemeral In-Memory Processing:**  
   Message payloads are evaluated in transient memory and discarded immediately following response serialization. No user input or forensic output is stored in a database, cookie, or local file.
3. **Strict DOM Text Sanitization:**  
   All dynamic content rendered in the frontend uses safe DOM APIs (`textContent`, `createElement`) to prevent Cross-Site Scripting (XSS) from malicious message payloads.
4. **Prompt Injection Guardrails:**  
   User messages are segregated within strict delimiter boundaries and treated strictly as untrusted evidence rather than system instructions.
5. **Credential & Secret Protection:**  
   `.env` and API keys are strictly excluded from version control. Backend error handlers catch exceptions and strip internal paths, tracebacks, or credentials before returning safe JSON error responses.
6. **Defensive HTTP Response Headers:**  
   Every response includes protective headers:
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `Referrer-Policy: no-referrer`

---

## Known Limitations

As an early-stage hackathon prototype, SHILD AI operates under explicit technical boundaries:

- **Prototype Status:** Designed as an educational, awareness, and triage tool. It is not an enterprise-certified email security gateway, antivirus scanner, or endpoint detection and response (EDR) agent.
- **Inference Latency:** Deep semantic reasoning on the hosted Gemma 4 preview cluster (`gemma-4-26b-a4b-it`) entails round-trip latency (typically 20–45s). Frontends implement bounded timeouts and clear progress indicators to manage this lifecycle.
- **Rate-Limit & Concurrency Constraints:** API calls are subject to Google AI Studio rate limits and quota caps on hosted preview models.
- **Conservative Entity Boundaries:** Unformatted numeric sequences (such as standalone 10-digit integers without phone labels or dashes) are intentionally ignored by regex extractors to avoid false positives on transaction counts, database IDs, or timestamps.

---

## Future Roadmap

The SHILD AI interface displays planned capability slots for future development:

- **Smart Reporter (Planned):**  
  Automated generation of formal evidentiary incident dossiers formatted for carrier reporting (shortcode `7726`), the FBI Internet Crime Complaint Center (IC3), and the Federal Trade Commission (FTC).
- **Scam Simulation Lab (Planned):**  
  An interactive, gamified sandbox allowing users to test their cognitive defense skills against synthetic, safe adversarial scam scenarios.
- **Offline / Local Model Acceleration:**  
  Support for running quantized Gemma 4 weights locally via llama.cpp or Ollama to enable air-gapped forensic analysis without internet connectivity.

---

## License & Attribution

- **Hackathon:** Built for the **Google Gemma 4 Hackathon**.
- **Model:** Powered by Google Gemma 4 open-weights technology (`gemma-4-26b-a4b-it`).
- **License:** Open-source prototype for educational, research, and non-commercial awareness purposes.

*SHILD AI — Think Before You Trust.*
