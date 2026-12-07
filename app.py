"""
SHILD AI - Cybersecurity Command Center & Scam Awareness Platform
Tagline: "Think Before You Trust."
Targeting: Best Use of Gemma 4 Hackathon Category

Hosted Gemma 4 Model Identifier: gemma-4-26b-a4b-it
Backend: Python Flask + Google GenAI SDK (google-genai)
"""

import os
import sys
import re
import json
import time
import random
import logging
import warnings
from typing import List, Optional
from flask import Flask, render_template, request, jsonify, Response
from dotenv import load_dotenv
from pydantic import BaseModel, Field, ValidationError

# Language Intelligence schemas & service (Stage 2A-3)
from language_intel_schemas import (
    LanguageIntelRequest,
    LanguageIntelResponse,
    ProcessingStatus,
    DetectedLanguage,
    LanguageConfidence,
    SupportedChannel,
    SafeErrorInfo
)
from language_intel_service import (
    run_language_intelligence,
    classify_genai_error,
    build_distinct_model_sequence,
)

# Smart Incident Reporter & PDF generation (Phase 3)
from smart_reporter import build_smart_report, generate_smart_report_pdf

# Filter non-critical deprecation and LibreSSL warnings on legacy system pythons
warnings.filterwarnings("ignore", category=FutureWarning, module="google.auth")
warnings.filterwarnings("ignore", category=FutureWarning, module="google.oauth2")
warnings.filterwarnings("ignore", message=".*urllib3 v2 only supports OpenSSL 1.1.1+.*")

# Load environment variables from .env file
load_dotenv()

# Configure logging (Never log user message content)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("shild_ai")

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

# Security & Model Configuration
GEMMA_MODEL_ID = os.getenv("GEMMA_MODEL", "gemma-4-26b-a4b-it")
FALLBACK_MODEL_NAME = os.getenv("SHILD_FALLBACK_MODEL", "gemini-3.5-flash-lite")
SECONDARY_FALLBACK_MODEL_NAME = os.getenv("SHILD_SECONDARY_FALLBACK_MODEL", "gemini-flash-latest")
MAX_MESSAGE_LENGTH = 10000  # Prevent payload abuse
ALLOWED_SOURCES = {"SMS", "WhatsApp", "Email", "Other"}

# Pydantic schema for structured Gemma 4 inference
class ScamAnalysisResponse(BaseModel):
    risk_level: str = Field(
        description="One of: 'High', 'Medium', 'Low', or 'Uncertain'"
    )
    summary: str = Field(
        description="A concise executive assessment of the message threat posture and communicative intent"
    )
    red_flags: List[str] = Field(
        description="List of specific suspicious phrases, urgency markers, spoofed identities, or threat cues found in the message"
    )
    manipulation_tactics: List[str] = Field(
        description="List of psychological manipulation techniques detected (e.g. Artificial Urgency, Authority Impersonation, Fear/Intimidation, Financial Bait)"
    )
    recommendations: List[str] = Field(
        description="Concrete, actionable safety steps the user should immediately follow to protect themselves"
    )


def extract_and_parse_json(raw_text: str) -> dict:
    """
    Robustly extract and parse a JSON object from raw model output.
    Handles raw JSON, Markdown code fences (```json ... ```), preambles,
    trailing text, and minor JSON quirks (like trailing commas).
    """
    if not raw_text or not raw_text.strip():
        raise ValueError("Gemma 4 returned an empty response.")

    text = raw_text.strip()

    # 1. Direct json.loads (ideal case: raw JSON)
    try:
        return json.loads(text)
    except Exception:
        pass

    # 2. Check for markdown code fences: ```json ... ``` or ``` ... ```
    fence_pattern = r"```(?:json)?\s*([\s\S]*?)\s*```"
    matches = re.findall(fence_pattern, text, re.IGNORECASE)
    for match in matches:
        match_str = match.strip()
        try:
            return json.loads(match_str)
        except Exception:
            s = match_str.find("{")
            e = match_str.rfind("}")
            if s != -1 and e != -1 and e > s:
                try:
                    return json.loads(match_str[s:e+1])
                except Exception:
                    cleaned = re.sub(r",\s*([\}\]])", r"\1", match_str[s:e+1])
                    try:
                        return json.loads(cleaned)
                    except Exception:
                        pass

    # 3. Look for the outermost JSON object in the entire text
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidate = text[start:end+1]
        try:
            return json.loads(candidate)
        except Exception:
            pass

        # 4. Clean trailing commas before } or ]
        cleaned = re.sub(r",\s*([\}\]])", r"\1", candidate)
        try:
            return json.loads(cleaned)
        except Exception:
            pass

    raise ValueError(f"Model output could not be parsed as JSON: {text[:160]}")


def get_gemini_api_key() -> Optional[str]:
    """Retrieve the Gemini API key from environment variables."""
    return os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")


# In-memory model verification cache to prevent redundant remote calls
_model_verification_cache = {
    "timestamp": 0.0,
    "result": None
}


def verify_gemma_model(api_key: str, model_id: str, force_refresh: bool = False) -> dict:
    """
    Verify that the requested Gemma 4 model is available for the given API key.
    Uses a 60s cache to avoid excessive roundtrips while keeping status fresh.
    Never silently substitute a Gemini model.
    """
    global _model_verification_cache
    now = time.time()
    if not force_refresh and _model_verification_cache["result"] and (now - _model_verification_cache["timestamp"] < 60):
        if _model_verification_cache["result"].get("available"):
            return _model_verification_cache["result"]

    try:
        from google import genai
        from google.genai import types
        retry_opts = types.HttpRetryOptions(
            attempts=3,
            initial_delay=1.0,
            exp_base=2.0,
            http_status_codes=[408, 429, 500, 502, 503, 504]
        )
        client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                timeout=20000,  # 20,000 ms = 20 seconds
                retry_options=retry_opts
            )
        )
        
        # Verify model availability
        model_info = client.models.get(model=model_id)
        res = {
            "available": True,
            "model_id": model_id,
            "display_name": getattr(model_info, "display_name", model_id),
            "description": getattr(model_info, "description", "Google Gemma 4 hosted open-weights model"),
            "supported_actions": getattr(model_info, "supported_actions", ["generateContent"]),
            "error": None
        }
        _model_verification_cache["timestamp"] = now
        _model_verification_cache["result"] = res
        return res
    except Exception as e:
        err_msg = str(e)
        logger.warning(f"Gemma 4 model verification failed for '{model_id}': {err_msg}")
        res = {
            "available": False,
            "model_id": model_id,
            "error": err_msg,
            "alternatives": (
                "Ensure your Google AI Studio API key has access to Gemma 4 models. "
                "Confirm that 'gemma-4-26b-a4b-it' is enabled for your Google Cloud / AI Studio project. "
                "Per hackathon requirements, SHILD AI will not silently substitute Gemini models."
            )
        }
        _model_verification_cache["timestamp"] = now
        _model_verification_cache["result"] = res
        return res


@app.after_request
def add_security_headers(response):
    """Add defensive HTTP security headers to all responses."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.route("/")
def index():
    """Render the SHILD AI Cybersecurity Command Center."""
    return render_template("index.html", default_model=GEMMA_MODEL_ID)


@app.route("/api/status", methods=["GET"])
def api_status():
    """
    Check environment configuration and Gemma 4 model status.
    Does not expose sensitive API keys to the frontend.
    """
    api_key = get_gemini_api_key()
    if not api_key or api_key == "your_gemini_api_key_here":
        return jsonify({
            "configured": False,
            "model": GEMMA_MODEL_ID,
            "status": "missing_api_key",
            "message": "GEMINI_API_KEY is not set in .env. Please configure your key to activate live inference."
        })

    # Verify model with API
    verification = verify_gemma_model(api_key, GEMMA_MODEL_ID)
    if verification["available"]:
        return jsonify({
            "configured": True,
            "model": GEMMA_MODEL_ID,
            "status": "ready",
            "message": f"Gemma 4 ({GEMMA_MODEL_ID}) verified and ready for live forensic inference."
        })
    else:
        return jsonify({
            "configured": True,
            "model": GEMMA_MODEL_ID,
            "status": "model_unavailable",
            "error": verification["error"],
            "alternatives": verification["alternatives"]
        }), 503


@app.route("/api/analyze", methods=["POST"])
def analyze_message():
    """
    Analyze a suspicious message using Google Gemma 4.
    Performs forensic scam detection, tactic deconstruction, and structured reporting.
    """
    import time
    start_time = time.time()

    # 1. Check API Key presence
    api_key = get_gemini_api_key()
    if not api_key or api_key == "your_gemini_api_key_here":
        return jsonify({
            "error": "API Key Missing",
            "code": "MISSING_API_KEY",
            "message": "GEMINI_API_KEY is not configured in your .env file. Please add your Gemini API key locally to enable real Gemma 4 inference."
        }), 401

    # 2. Parse and validate JSON payload
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({
            "error": "Invalid Request",
            "code": "INVALID_JSON",
            "message": "Request body must be a valid JSON object."
        }), 400

    raw_message = data.get("message")
    source = data.get("source", "Other")

    if not raw_message or not isinstance(raw_message, str) or not raw_message.strip():
        return jsonify({
            "error": "Empty Message",
            "code": "EMPTY_MESSAGE",
            "message": "Please enter a message to analyze."
        }), 400

    message_text = raw_message.strip()
    if len(message_text) > MAX_MESSAGE_LENGTH:
        return jsonify({
            "error": "Message Too Long",
            "code": "PAYLOAD_TOO_LARGE",
            "message": f"Message exceeds maximum allowed length of {MAX_MESSAGE_LENGTH} characters."
        }), 400

    if source not in ALLOWED_SOURCES:
        source = "Other"

    # Log operational metadata only (Never log sensitive message content)
    logger.info(f"Analysis requested | Source: {source} | Length: {len(message_text)} chars | Model: {GEMMA_MODEL_ID}")

    # 3. Model Inference via Google GenAI SDK with Exponential Backoff
    try:
        from google import genai
        from google.genai import types
        from google.genai.errors import ServerError, APIError

        # Configure native SDK client with single attempt (no hidden nested SDK retries)
        # Retries are bounded and managed explicitly by the application loop below
        retry_opts = types.HttpRetryOptions(
            attempts=1
        )

        # Configure client with 50,000 ms (50 seconds) timeout per attempt
        client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                timeout=50000,
                retry_options=retry_opts
            )
        )

        # Structured inference prompt for Gemma 4 with balanced forensic criteria
        full_prompt = (
            "You are SHILD AI's specialized cybersecurity scam detection intelligence powered by Google Gemma 4.\n"
            "Your mission: Provide balanced, objective, and forensic threat evaluation of digital messages across SMS, WhatsApp, Email, and Other channels.\n\n"
            "EVALUATION CRITERIA & RISK LEVELS:\n"
            "- CLASSIFY AS 'High': Conclusive fraud, smishing/phishing attacks, deceptive OTP/credential harvesting links, fake package alerts with lookalike domains, advance-fee fraud, executive impersonation (e.g., urgent gift cards), or coercive threats of account lockout. High risk requires demonstrable malicious indicators (such as deceptive URLs/links, solicitations for passwords/PINs/OTPs, or coercive financial demands) in the message payload.\n"
            "- CLASSIFY AS 'Medium' (Moderate Risk): Ambiguous communications, unsolicited transaction alerts requesting engagement replies (e.g., YES/NO responses to confirm/deny activity) without malicious links or credential theft, or messages requiring independent out-of-band verification. An alert that mimics a bank notification but contains no phishing link and asks for no passwords, PINs, or OTPs is 'Medium' (Moderate Risk) across all channels—do not escalate to 'High' solely because of the delivery channel.\n"
            "- CLASSIFY AS 'Uncertain': Messages with insufficient evidence or ambiguous intent where fraud cannot be confirmed or ruled out, requiring independent verification.\n"
            "- CLASSIFY AS 'Low': Routine, benign, or legitimate messages (e.g., standard calendar invites, meeting notes, genuine order confirmations, benign personal or work updates, standard receipts). Do NOT flag a message as a scam solely because it mentions financial transactions, invoices, account security, company names, or scheduling urgency.\n\n"
            "FORENSIC ANALYSIS RULES:\n"
            "1. Cross-Channel Severity Consistency: Evaluate the message's inherent suspicious indicators consistently across channels (SMS, WhatsApp, Email, Other). Channel context must be discussed in the summary, red flags, and recommendations (e.g., noting channel conventions, unverified delivery, or mismatched phrases like 'via text' in email), but channel context alone MUST NOT arbitrarily inflate or deflate risk severity. Identical messages with identical available evidence must produce consistent risk levels across all channels. Do not elevate an alert lacking malicious links or credential requests to 'High' simply because the user selected WhatsApp, Email, or Other.\n"
            "2. Distinguish Content Risk from Sender Verification: Never assume a sender is authentic based on message text alone (cellular sender IDs, WhatsApp handles, or email headers cannot be authenticated from body text alone). A 'Low' risk classification assesses absence of suspicious content indicators (no credential demands, phishing links, or coercive pressure), while a 'Medium' risk classification flags unverified alerts and engagement prompts. Clearly distinguish suspicious-content presence from unverified sender authenticity, and always recommend verifying transactions through the official banking app or independently accessed website.\n"
            "3. Links & Credential Harvesting: Inspect for lookalike domains or suspicious links. Note whether any passwords, PINs, OTPs, or full card numbers are requested. Legitimate automated alerts do not solicit OTPs or credentials.\n"
            "4. For clean legitimate messages, 'red_flags' and 'manipulation_tactics' should be empty lists [], and 'recommendations' should include standard hygiene (e.g., 'No action required if expected; verify in official app if unexpected').\n"
            "5. If foreign languages are used, translate and explain cultural context.\n\n"
            f"MESSAGE RECEIVED VIA {source}:\n"
            f'"""\n{message_text}\n"""\n\n'
            "You MUST respond ONLY with a valid JSON object matching this exact schema (no Markdown code fences, no extra commentary):\n"
            "{\n"
            '  "risk_level": "High" | "Medium" | "Low" | "Uncertain",\n'
            '  "summary": "Concise executive assessment of threat posture, channel context, and communicative intent",\n'
            '  "red_flags": ["Specific suspicious phrase or indicator 1", "Indicator 2"],\n'
            '  "manipulation_tactics": ["Psychological tactic 1", "Tactic 2"],\n'
            '  "recommendations": ["Defensive action step 1", "Step 2"]\n'
            "}"
        )

        # Bounded application-level retry loop with strict wall-clock time budget
        model_sequence = build_distinct_model_sequence(
            GEMMA_MODEL_ID, FALLBACK_MODEL_NAME, SECONDARY_FALLBACK_MODEL_NAME
        )
        MAX_RETRIES = len(model_sequence)
        TIME_BUDGET = 80.0  # seconds (allows automatic failover retries within 105s client timeout)
        next_attempt_timeout_sec = 25.0
        start_monotonic = time.monotonic()
        active_model = model_sequence[0]
        response = None
        last_error = None

        for attempt in range(1, MAX_RETRIES + 1):
            attempt_timeout_sec = 22.0 if attempt == 1 else 25.0
            try:
                logger.info(
                    f"Inference attempt {attempt}/{MAX_RETRIES} | model={active_model} | "
                    f"timeout={attempt_timeout_sec:.0f}s | source={source}..."
                )
                gen_config_kwargs = {
                    "response_mime_type": "application/json",
                    "temperature": 0.1,
                    "max_output_tokens": 4096,
                    "http_options": types.HttpOptions(
                        timeout=int(attempt_timeout_sec * 1000),
                        retry_options=retry_opts,
                    ),
                }
                if "gemini-2.5" in active_model.lower():
                    gen_config_kwargs["thinking_config"] = types.ThinkingConfig(thinking_budget=0)

                response = client.models.generate_content(
                    model=active_model,
                    contents=full_prompt,
                    config=types.GenerateContentConfig(**gen_config_kwargs)
                )
                if response and response.text:
                    break
                else:
                    logger.warning(f"Attempt {attempt}: Empty text response received, retrying...")
                    if attempt < MAX_RETRIES:
                        elapsed = time.monotonic() - start_monotonic
                        backoff = 0.5 + random.uniform(0.1, 0.3)
                        if elapsed + backoff + next_attempt_timeout_sec > TIME_BUDGET:
                            logger.warning(
                                f"Aborting retries: insufficient remaining budget "
                                f"({elapsed:.1f}s elapsed, backoff {backoff:.1f}s + {next_attempt_timeout_sec:.0f}s attempt > {TIME_BUDGET:.0f}s budget)."
                            )
                            break
                        active_model = model_sequence[attempt]
                        time.sleep(backoff)
            except Exception as attempt_err:
                last_error = attempt_err
                err_info = classify_genai_error(attempt_err)
                err_msg = str(attempt_err)
                elapsed = time.monotonic() - start_monotonic
                if err_info["is_transient"] and attempt < MAX_RETRIES:
                    if err_info["is_model_not_found"] or err_info["is_model_restricted"]:
                        backoff = 0.0
                    elif err_info["is_rate_limit"]:
                        prov_delay = err_info["retry_delay_sec"]
                        if err_info["quota_scope"] != "daily" and prov_delay is not None and 0 < prov_delay <= 5.0:
                            backoff = prov_delay
                        else:
                            backoff = 0.0
                    else:
                        backoff = 0.5 + random.uniform(0.1, 0.3)

                    if elapsed + backoff + next_attempt_timeout_sec > TIME_BUDGET:
                        logger.warning(
                            f"Aborting retries on attempt {attempt}: insufficient remaining budget "
                            f"({elapsed:.1f}s elapsed, backoff {backoff:.1f}s + {next_attempt_timeout_sec:.0f}s attempt > {TIME_BUDGET:.0f}s budget)."
                        )
                        raise attempt_err

                    next_model = model_sequence[attempt]
                    logger.warning(
                        f"Switching Phase 1 model from {active_model} to {next_model} "
                        f"after {'429/' + err_info['quota_scope'] if err_info['is_rate_limit'] else type(attempt_err).__name__}."
                    )
                    active_model = next_model
                    logger.warning(f"Attempt {attempt} encountered transient upstream error ({err_msg}). Retrying in {backoff:.1f}s...")
                    if backoff > 0:
                        time.sleep(backoff)
                else:
                    raise attempt_err

        # 4. Parse and Validate Model Output
        raw_text = response.text if response else None
        if not raw_text:
            raise ValueError("Gemma 4 returned an empty response after retries.")

        # Robust JSON extraction handling raw JSON, markdown fences, and preambles
        parsed_json = extract_and_parse_json(raw_text)

        # Validate with existing Pydantic model (rejects missing fields or malformed structures)
        validated_analysis = ScamAnalysisResponse.model_validate(parsed_json)

        # Normalize risk level
        risk_raw = validated_analysis.risk_level.strip().upper()
        if "HIGH" in risk_raw:
            risk_level = "High"
        elif "LOW" in risk_raw:
            risk_level = "Low"
        elif "UNCERTAIN" in risk_raw or "AMBIGUOUS" in risk_raw:
            risk_level = "Uncertain"
        else:
            risk_level = "Medium"

        # Update verified status cache only when the primary Gemma 4 model succeeded
        if active_model == GEMMA_MODEL_ID:
            _model_verification_cache["timestamp"] = time.time()
            _model_verification_cache["result"] = {
                "available": True,
                "model_id": GEMMA_MODEL_ID,
                "display_name": GEMMA_MODEL_ID,
                "description": "Google Gemma 4 hosted open-weights model",
                "supported_actions": ["generateContent"],
                "error": None
            }

        duration = time.time() - start_time
        logger.info(f"Analysis completed in {duration:.2f}s | Source: {source} | Risk: {risk_level} | Model: {active_model}")

        return jsonify({
            "status": "success",
            "model": active_model,
            "source": source,
            "duration_seconds": round(duration, 2),
            "analysis": {
                "risk_level": risk_level,
                "summary": validated_analysis.summary,
                "red_flags": validated_analysis.red_flags,
                "manipulation_tactics": validated_analysis.manipulation_tactics,
                "recommendations": validated_analysis.recommendations
            }
        })

    except Exception as e:
        duration = time.time() - start_time
        err_type = type(e).__name__
        err_msg = str(e)
        err_info = classify_genai_error(e)
        logger.error(f"Inference error ({err_type}) after {duration:.2f}s: {err_msg}")

        # Distinguish error types clearly for the user
        if err_info["is_invalid_credentials"]:
            return jsonify({
                "error": "Authentication Failed",
                "code": "INVALID_API_KEY",
                "message": "The provided GEMINI_API_KEY is invalid or unauthorized. Please verify your key at https://aistudio.google.com/apikey.",
                "details": err_msg
            }), 401

        elif err_info["is_access_restricted"]:
            return jsonify({
                "error": "API Access Restricted",
                "code": "API_ACCESS_RESTRICTED",
                "message": "API access is restricted for this project or API key. Check Google AI Studio permissions and enabled APIs.",
                "details": err_msg
            }), 403

        elif err_info["is_model_restricted"]:
            return jsonify({
                "error": "Model Access Denied",
                "code": "MODEL_ACCESS_DENIED",
                "message": "Access to the configured AI models was denied by upstream permissions.",
                "details": err_msg
            }), 403

        elif err_info["is_endpoint_not_found"]:
            return jsonify({
                "error": "Endpoint Not Found",
                "code": "ENDPOINT_NOT_FOUND",
                "message": "The requested upstream API endpoint or resource was not found.",
                "details": err_msg
            }), 404

        elif err_info["is_model_not_found"]:
            return jsonify({
                "error": "Model Unavailable",
                "code": "MODEL_NOT_FOUND",
                "model": GEMMA_MODEL_ID,
                "message": (
                    "The requested model was not found or is not accessible with your API key. "
                    "Ensure your API key has access in Google AI Studio."
                ),
                "details": err_msg
            }), 404

        elif err_info["is_rate_limit"]:
            if err_info["quota_scope"] == "daily":
                return jsonify({
                    "error": "Daily Quota Exhausted",
                    "code": "DAILY_QUOTA_EXHAUSTED",
                    "message": "Daily Google GenAI API quota has been exhausted across available models. Please try again after quota reset.",
                    "details": err_msg
                }), 429
            return jsonify({
                "error": "Rate Limit Exceeded",
                "code": "RATE_LIMIT",
                "message": "Google GenAI API rate limit reached across available models. Please wait a few seconds and try again.",
                "details": err_msg
            }), 429

        elif err_info["is_timeout"]:
            return jsonify({
                "error": "Inference Timeout",
                "code": "REQUEST_TIMEOUT",
                "message": "The analysis request timed out while contacting upstream AI models. Please try again.",
                "details": err_msg
            }), 504

        elif "500" in err_msg or "503" in err_msg or "INTERNAL" in err_msg.upper() or "UNAVAILABLE" in err_msg.upper() or "Internal error" in err_msg:
            return jsonify({
                "error": "Upstream AI Engine Busy",
                "code": "UPSTREAM_TEMPORARY_ERROR",
                "model": GEMMA_MODEL_ID,
                "message": (
                    "Google AI Studio's hosted models returned a temporary upstream error (500/503). "
                    "Automatic retries were exhausted across available models; please wait a moment and try again."
                ),
                "details": err_msg
            }), 503

        elif "ConnectError" in err_type or "nodename nor servname" in err_msg or "Network" in err_type:
            return jsonify({
                "error": "Network Connection Failure",
                "code": "NETWORK_ERROR",
                "message": "Unable to reach Google GenAI API servers. Please check your network connection.",
                "details": err_msg
            }), 503

        elif isinstance(e, ValidationError):
            return jsonify({
                "error": "Schema Validation Error",
                "code": "SCHEMA_VALIDATION_ERROR",
                "message": "The model response did not conform to the expected security analysis structure.",
                "details": str(e)
            }), 502

        elif "could not be parsed as JSON" in err_msg or "empty response" in err_msg.lower():
            return jsonify({
                "error": "Model Output Unparseable",
                "code": "MALFORMED_OUTPUT",
                "message": "The model response could not be parsed as structured JSON. Please retry.",
                "details": err_msg
            }), 502

        else:
            return jsonify({
                "error": "Inference Error",
                "code": "INFERENCE_FAILURE",
                "message": f"Gemma 4 processing error: {err_msg}",
                "details": err_msg
            }), 500


@app.route("/api/language-intel", methods=["POST"])
def language_intelligence():
    """
    Dedicated endpoint for Language Intelligence & translation (Stage 2A-3).
    Validates input using LanguageIntelRequest and returns structured LanguageIntelResponse.

    Stage 2A-3 Implementation:
    Executes live Gemma 4 inference for language detection, faithful English translation,
    conservative entity preservation validation, and suspicious phrase explanations.
    """
    # 1. Parse and validate JSON body
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({
            "error": "Invalid Request",
            "code": "INVALID_JSON",
            "message": "Request body must be a valid JSON object."
        }), 400

    # 2. Validate against LanguageIntelRequest schema
    try:
        req = LanguageIntelRequest.model_validate(data)
    except ValidationError as val_err:
        first_error = val_err.errors()[0]
        field_name = first_error.get("loc", ["request"])[-1]
        msg = first_error.get("msg", "Invalid input.")
        # Map specific validation errors to clean, informative codes
        if "maximum allowed length" in msg.lower():
            err_code = "PAYLOAD_TOO_LARGE"
        elif "message" in str(field_name).lower() or "empty" in msg.lower() or "whitespace" in msg.lower():
            err_code = "EMPTY_MESSAGE"
        elif "channel" in str(field_name).lower():
            err_code = "INVALID_CHANNEL"
        else:
            err_code = "VALIDATION_ERROR"

        return jsonify({
            "error": "Validation Error",
            "code": err_code,
            "message": msg
        }), 400
    except Exception as e:
        return jsonify({
            "error": "Invalid Request",
            "code": "INVALID_REQUEST",
            "message": "Could not validate request payload."
        }), 400

    # 3. Log operational metadata only (Never log message text)
    logger.info(f"Language intel requested | Channel: {req.channel.value} | Length: {len(req.message)} chars")

    # 4. Execute Language Intelligence via Gemma 4 service (Stage 2A-3)
    try:
        api_key = get_gemini_api_key()
        response_data, http_status = run_language_intelligence(
            message=req.message,
            channel=req.channel,
            api_key=api_key,
            model_id=GEMMA_MODEL_ID
        )
        return jsonify(response_data.model_dump()), http_status

    except Exception as e:
        err_type = type(e).__name__
        logger.error(f"Unexpected top-level error in /api/language-intel ({err_type})")
        # Defensive fallback: Never expose internal stack traces or secrets
        fallback_resp = LanguageIntelResponse(
            status=ProcessingStatus.ERROR,
            channel=req.channel,
            original_message=req.message,
            error=SafeErrorInfo(
                code="INTERNAL_ERROR",
                message="An unexpected error occurred while processing the language intelligence request."
            )
        )
        return jsonify(fallback_resp.model_dump()), 500


@app.route("/api/smart-report", methods=["POST"])
def smart_report():
    """
    Construct a verified incident report dossier (Phase 3).
    Reuses in-memory Phase 1 and Phase 2 outputs with zero additional LLM inference.
    """
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({
            "error": "Invalid Request",
            "code": "INVALID_JSON",
            "message": "Request body must be a valid JSON object."
        }), 400

    try:
        report = build_smart_report(data)
        logger.info(
            f"Smart report generated | Region: {report.get('region')} | "
            f"Channel: {report.get('original_evidence', {}).get('channel')} | "
            f"SHA256: {report.get('original_evidence', {}).get('sha256_fingerprint', '')[:8]}..."
        )
        return jsonify({"report": report}), 200

    except ValueError as ve:
        err_msg = str(ve)
        code = "VALIDATION_ERROR"
        if "maximum allowed length" in err_msg.lower():
            code = "PAYLOAD_TOO_LARGE"
        elif "non-empty string" in err_msg.lower():
            code = "EMPTY_MESSAGE"
        elif "channel" in err_msg.lower():
            code = "INVALID_CHANNEL"
        elif "region" in err_msg.lower():
            code = "INVALID_REGION"
        elif "analysis" in err_msg.lower():
            code = "MISSING_ANALYSIS"

        return jsonify({
            "error": "Validation Error",
            "code": code,
            "message": err_msg
        }), 400

    except Exception as e:
        err_type = type(e).__name__
        logger.error(f"Unexpected error in /api/smart-report ({err_type})")
        return jsonify({
            "error": "Report Generation Error",
            "code": "INTERNAL_ERROR",
            "message": "An error occurred while compiling the evidence report dossier."
        }), 500


@app.route("/api/smart-report/pdf", methods=["POST"])
def smart_report_pdf():
    """
    Generate and download an in-memory forensic PDF incident dossier (Phase 3).
    Evaluates evidence ephemerally in memory without writing to disk.
    """
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({
            "error": "Invalid Request",
            "code": "INVALID_JSON",
            "message": "Request body must be a valid JSON object."
        }), 400

    try:
        report = build_smart_report(data)
        pdf_bytes = generate_smart_report_pdf(report)
        logger.info(
            f"Smart report PDF exported | Size: {len(pdf_bytes)} bytes | "
            f"SHA256: {report.get('original_evidence', {}).get('sha256_fingerprint', '')[:8]}..."
        )
        return Response(
            bytes(pdf_bytes),
            mimetype="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="shild-ai-scam-report.pdf"'
            }
        )

    except ValueError as ve:
        err_msg = str(ve)
        code = "VALIDATION_ERROR"
        if "maximum allowed length" in err_msg.lower():
            code = "PAYLOAD_TOO_LARGE"
        elif "non-empty string" in err_msg.lower():
            code = "EMPTY_MESSAGE"
        elif "channel" in err_msg.lower():
            code = "INVALID_CHANNEL"
        elif "region" in err_msg.lower():
            code = "INVALID_REGION"
        elif "analysis" in err_msg.lower():
            code = "MISSING_ANALYSIS"

        return jsonify({
            "error": "Validation Error",
            "code": code,
            "message": err_msg
        }), 400

    except Exception as e:
        err_type = type(e).__name__
        logger.error(f"Unexpected error in /api/smart-report/pdf ({err_type})")
        return jsonify({
            "error": "PDF Generation Error",
            "code": "PDF_EXPORT_FAILURE",
            "message": "An error occurred while generating the PDF evidence dossier."
        }), 500


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    debug_mode = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1", "yes")
    print(f"\n========================================================")
    print(f"  SHILD AI - Think Before You Trust")
    print(f"  Powered by Google Gemma 4 ({GEMMA_MODEL_ID})")
    print(f"  Server starting on: http://127.0.0.1:{port}")
    print(f"========================================================\n")
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
