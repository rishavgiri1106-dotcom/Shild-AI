# SHILD AI — Think Before You Trust.

> **An AI-powered cognitive defense and scam deconstruction command center powered by Google Gemma 4 (`gemma-4-26b-a4b-it`).**

---

## Overview & The Problem

Digital communication channels—SMS, WhatsApp, email, and social messaging—are inundated with sophisticated social engineering attacks. Threat actors exploit emotional vulnerabilities: artificial panic over suspended bank accounts, fake cryptocurrency investment tasks, executive impersonation (Business Email Compromise), and vernacular urgency targeted at non-native speakers.

Traditional security tools rely primarily on passive filtering: they silently quarantine messages or assign binary "spam" scores without explaining the threat. When a deceptive message slips past these filters, users are left unprepared to recognize the manipulation tactics at play.

**SHILD AI** shifts the digital safety paradigm from passive filtering to **cognitive defense**. Rather than acting as a black box, SHILD AI deconstructs incoming threats in real time. It identifies deceptive psychological triggers, validates embedded technical entities (links, phone numbers, OTPs, transaction IDs), decodes regional dialect manipulation, and equips users with clear, actionable defensive countermeasures.

---

## How SHILD AI Works: High-Level Architecture

SHILD AI operates as a modular four-phase cognitive defense pipeline powered by Google Gemma 4 (`gemma-4-26b-a4b-it`), a deterministic entity validation layer, a zero-LLM evidentiary Smart Reporter, and a 100% client-side Scam Simulation Lab:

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
   [ Phase 1: Core Analyzer ]                          [ Phase 2: Language Intel ]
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
                      +-------------------+-------------------+
                                          | (Reuses In-Memory Phase 1 & Phase 2;
                                          |  Zero Extra LLM Inference Calls)
                                          v
                      +---------------------------------------+
                      |     Phase 3: SHILD Smart Reporter     |
                      |  POST /api/smart-report               |
                      |  POST /api/smart-report/pdf           |
                      |                                       |
                      | * 5-Section Evidence Dossier          |
                      | * Verbatim UTF-8 + SHA-256 Integrity  |
                      | * Defanged Threat Indicators          |
                      | * Verified Regional Reporting Guide   |
                      | * Ephemeral PDF / Print / Copy Export |
                      +---------------------------------------+
```

### Multi-Phase Pipeline Workflow:
1. **Phase 1 — Core Scam Analysis (`POST /api/analyze`):**  
   Evaluates the message against cybersecurity threat models to extract risk ratings, red flags, underlying psychological manipulation tactics (urgency, authority, scarcity, fear), and defensive action checklists.
2. **Phase 2 — Multilingual Language Intelligence (`POST /api/language-intel`):**
   Runs sequentially after Phase 1 completes with strict failure isolation to avoid concurrent API burst contention. It detects the language/dialect, generates a faithful forensic English translation, verifies entity preservation, and explains dialectal threat phrasing.
3. **Cross-Layer Discrepancy Check:**  
   If Phase 1 assigns a "Low Risk" rating to an unfamiliar language message, but Phase 2 uncovers coercive phrasing or high-pressure dialect markers, SHILD AI flags a cross-layer discrepancy alert to prevent deceptive false-negative classifications.
4. **Phase 3 — SHILD Smart Reporter (`POST /api/smart-report` & `POST /api/smart-report/pdf`):**  
   Runs purely in transient memory by reusing active Phase 1 and Phase 2 results already held in frontend state—making **zero extra LLM calls**—to organize cryptographic evidence, defang extracted indicators, attach verified regional reporting procedures, and export white-paper PDF/print dossiers on user demand.
5. **Phase 4 — SHILD Scam Simulation Lab (`static/js/simulation_scenarios.js`):**  
   A 100% client-side, curated interactive cybersecurity training sandbox enabling users to classify realistic synthetic messages, earn points for forensic clue recognition, review explanations, and retry missed scenarios with zero LLM calls or external requests.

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
- **Broad Multilingual Detection & Dialect Mapping:** Uses model-driven language detection across English, Hindi, Spanish, Hinglish, German, French, Arabic (with RTL rendering support), Portuguese, Japanese, Chinese, Russian, mixed/code-switched text, and other languages supported by the configured AI model. Reports uncertainty honestly when input is ambiguous or unintelligible.
- **Faithful English Translation:** Produces a side-by-side English translation that preserves the original coercive tone and conversational nuance.
- **Cross-Lingual Threat Phrasing:** Isolates high-risk phrases, provides English equivalents, and explains the deceptive psychology behind each phrase.
- **Native English Optimization:** When input is identified as native English, redundant translation cards are omitted cleanly to present a streamlined single-column forensic breakdown.

### 3. Phase 3 — SHILD Smart Reporter
- **5-Section Forensic Evidence Dossier:** Enforces strict structural separation across five distinct sections:
  1. *Original Evidence & Cryptographic Verification:* Preserves the 100% verbatim UTF-8 input message (never trimmed, normalized, translated, or defanged) alongside its exact SHA-256 hex fingerprint, delivery channel, and UTC capture timestamp.
  2. *Extracted Technical Indicators:* Deterministic extraction of defanged URLs (`hxxp://` / `hxxps://`), phone numbers, email addresses, monetary amounts, OTPs/verification codes, and transaction IDs.
  3. *AI Triage Assessment:* Summarizes Phase 1 findings and optional Phase 2 multilingual translation with an explicit non-forensic triage classification note.
  4. *Voluntary User Context:* Captures optional financial loss declaration, incident date/time, and bounded notes clearly labeled as unverified user input.
  5. *Verified Regional Reporting Guidance:* Static, hardcoded official reporting steps tailored by jurisdiction.
- **Static Allowlisted Reporting Directory:** Provides verified official guidance for **India** (`cybercrime.gov.in`, National Cybercrime Helpline `1930`, and DoT Sanchar Saathi Chakshu Portal `sancharsaathi.gov.in/sfc`), the **United States** (FBI IC3 `ic3.gov`, FTC `reportfraud.ftc.gov`, and carrier spam shortcode `7726`), and an explicit unverified-region fallback advising direct contact with national authorities or financial providers.
- **Ephemeral PDF, Print & Text Export:** Generates clean white-paper PDFs completely in memory (`io.BytesIO`) via `fpdf2` with automatic system Unicode font probing (supporting Hindi Devanagari, Hinglish, and the `₹` symbol) and an honest fallback disclosure when Unicode fonts are unavailable; pairs with a crisp 2-page browser `@media print` stylesheet and one-click plain-text clipboard export.
- **User-Controlled Safety Boundary:** Smart Reporter is strictly user-initiated and user-controlled. It **never** automatically submits complaints to external websites or portals, **never** sends emails or SMS, **never** stores user data on disk or in a database, and **never** claims or implies that a complaint has been officially filed.

### 4. Phase 4 — SHILD Scam Simulation Lab
- **100% Client-Side Curated Training Bank (`simulation_scenarios.js`):** Features 18 pre-audited, strictly fictional scenarios across **3 difficulty tiers** (`Beginner`, `Intermediate`, `Advanced` — 6 each with a strict `2 legitimate : 2 suspicious : 2 scam` balance) and **7 threat categories** (`UPI & Payment Traps`, `Phishing & Lookalike Domains`, `Bank & KYC Impersonation`, `Fake Job & Task Scams`, `Delivery & Customs Scams`, `Investment & Guaranteed Return Scams`, and `Legitimate Everyday Communications`), including realistic English and Hinglish outreach.
- **Exploit-Proof Deterministic Scoring:** Combines a **0–60 pt** 3x3 classification verdict matrix (`60` exact match on `Legitimate`/`Suspicious`/`Scam`, `25`/`30` cautious adjacent partial credit, `0` miss) with **0–40 bonus pts** for forensic clue identification (`+20` per valid indicator, `-10` per distractor, deduplicated and clamped `[0, 40]`). Across a balanced 6-scenario session (`600` max pts), always guessing `Suspicious` earns **`220/600` (`36.7%`) verdict-only** (excluding clue scores), and selecting `Suspicious` alongside all four candidate clues (`+20` clue pts per scenario) yields **`340/600` (`56.7%`)**—still below the `60%` mastery threshold.
- **Session Diagnostics & Missed Retry Loop:** Tracks Threat Catch Rate (accuracy on `scam` + `suspicious`), Legitimate Accuracy (false-alarm resistance), category performance, and a dedicated **Retry Missed Scenarios** queue while keeping analyzer Phase 1–3 state completely isolated.
- **Strict Fictional & XSS Safety:** All domains use RFC 2606 reserved suffixes (`.example`, `.test`, `.invalid`, formatted as non-clickable text), phone numbers use reserved fictional ranges (`+91-90000-014XX` / `+1-555-01XX`), UPI handles use `@exampleupi`, and all DOM rendering uses `textContent` exclusively.

### 5. Deterministic Entity Integrity Validation (`entity_validator.py`)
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
| **PDF & Evidence Export** | `fpdf2 (>=2.8.8,<3.0.0)`, `hashlib` | In-memory white-paper PDF generation (`io.BytesIO`) and SHA-256 evidence fingerprinting |
| **Config & Secrets** | `python-dotenv>=1.0.0,<2.0.0` | Local environment variable management (`.env`) |
| **Frontend** | HTML5, Vanilla JavaScript (ES6+), Modern CSS3 | Responsive Cyber Command Center UI & `@media print` dossier stylesheet (zero npm, zero build steps) |
| **Persistence** | None (Stateless In-Memory) | Messages and evidence dossiers are processed ephemerally; no database or disk storage is used |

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

### 1. Automated Test Suites (437 Currently Runnable Tests)
- **148 Python Backend Unit & API Tests (`unittest`):**
  Comprehensive coverage across entity extraction (`test_entity_validator.py`: 60 tests), language intelligence schemas, failover, and API error descriptors (`test_language_intel_api.py`: 60 tests), and Smart Reporter SHA-256 integrity, indicator defanging, regional allowlists, in-memory PDF generation, and endpoint validation (`test_smart_reporter.py`: 28 tests).
  ```bash
  python -m unittest test_entity_validator.py test_language_intel_api.py test_smart_reporter.py
  ```
- **289 Frontend JavaScriptCore Tests (`JavaScriptCore`):**  
  `32` Smart Reporter DOM tests (`test_smart_reporter.js`) validating dossier lifecycle, region switching, Phase 2 null/error resilience, strict `textContent` XSS escaping, sidebar navigation, and copy/print exports; and `257` Scam Simulation Lab unit & integration tests (`test_simulation_lab.js`) validating all 18 scenarios, fictional safety audits, 3x3 scoring, clue clamping, summary metrics, single-category `null`/`N/A` and `NaN`/`Infinity` edge cases, Retry Missed mode, Phase 1–3 state isolation, and strict `textContent` XSS escaping. *(Note: `76` core Command Center tests were historically referenced in Phase 2 documentation and are not currently present as a standalone test file on disk.)*
  ```bash
  /System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc test_smart_reporter.js
  /System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc test_simulation_lab.js
  ```
- **Syntax Compilation:**  
  All Python modules pass syntax checks via `py_compile`:
  ```bash
  python -m py_compile app.py entity_validator.py language_intel_schemas.py language_intel_service.py smart_reporter.py test_entity_validator.py test_language_intel_api.py test_smart_reporter.py
  ```

### 2. Live Browser End-to-End & Scenario Verification
- **Live End-to-End Verification Across Phases 1–4:** Verified against the local Flask server (`http://127.0.0.1:5000`), including live Gemma 4 analysis, multilingual translation, Smart Reporter dossier compilation, live PDF download with Unicode `₹`/Devanagari glyph support, clean 2-page Chrome print preview (`@media print`), and live Scam Simulation Lab scenario flow.
- **Manual Synthetic Scenario Matrix (13 Scenarios):**
  - **6 Legitimate Baseline Messages:** Verifying low false-positive behavior on authentic transaction receipts, standard login OTPs, automated delivery updates, and routine appointment reminders.
  - **7 Synthetic Scam Scenarios:** Deconstructing sophisticated social engineering attacks across SMS, WhatsApp, Email, and Other channels spanning English, Hinglish, Devanagari Hindi, and Spanish (smishing lures, task scams, executive BEC fraud, UPI account suspensions, and crypto advance-fee pretexts).
- **Testing Integrity Note:** Automated tests verify code logic, schema integrity, and error boundaries; they do not represent statistical guarantees of detection accuracy against all novel real-world social engineering variants.

---

## Security & Privacy Considerations

SHILD AI was designed with a defensive, privacy-first posture:

1. **Zero Link Traversal:**  
   URLs contained in messages are treated as hostile artifacts. SHILD AI analyzes domain strings and query structures lexically and semantically—it never executes HTTP requests, downloads payloads, or resolves DNS against suspect URLs.
2. **Ephemeral In-Memory Processing:**  
   Message payloads and Smart Reporter dossiers are evaluated in transient memory and discarded immediately following response serialization. No user input, forensic output, or generated PDF is stored in a database, cookie, or local file.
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
- **Multilingual Coverage Boundaries:** Translation quality and coverage depend on the active Google AI Studio model; genuinely unintelligible or unsupported inputs return an explicit `uncertain_detection` or `unsupported_language` status rather than fabricated translations.

---

## Future Roadmap

Planned future engineering directions beyond Phases 1–4:

- **Offline / Local Model Acceleration (Planned):**  
  Support for running quantized Gemma 4 weights locally via llama.cpp or Ollama to enable air-gapped forensic analysis without internet connectivity.

---

## License & Attribution

- **Hackathon:** Built for the **Google Gemma 4 Hackathon**.
- **Model:** Powered by Google Gemma 4 open-weights technology (`gemma-4-26b-a4b-it`).
- **License:** Open-source prototype for educational, research, and non-commercial awareness purposes.

*SHILD AI — Think Before You Trust.*
