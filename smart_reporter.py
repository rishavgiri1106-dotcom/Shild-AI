"""
SHILD AI - Smart Incident Reporter & Evidence Organizer
Module: smart_reporter.py

Provides structured evidentiary organization, cryptographic fingerprinting,
verified reporting guidance, and in-memory forensic PDF generation.

Principles & Prohibitions:
1. Strict User-Controlled Assistant: Never automatically submits reports to
   external portals, sends emails/SMS, or claims a complaint was filed.
2. Ephemeral In-Memory Processing: Zero writes to disk or databases; PDF is
   rendered purely in memory via io.BytesIO.
3. Evidentiary Integrity:
   - original_evidence.original_message is NEVER trimmed, normalized,
     defanged, redacted, or translated.
   - SHA-256 fingerprint is computed directly from original_message.encode("utf-8").
4. Indicator Defanging: URLs are defanged (hxxp://, hxxps://) ONLY inside
   extracted_indicators, while original_evidence remains 100% verbatim.
5. Zero Fabrication: Indicators default to empty lists []; reporting portals
   are restricted to a static, verified allowlist.
6. Zero Extra LLM Calls: Reuses Phase 1 and Phase 2 outputs already held in memory.
"""

import os
import re
import io
import hashlib
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple, Union

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from entity_validator import extract_entities, EntityType

# Application-wide message size constraint
MAX_MESSAGE_LENGTH = 10000

# Channel and Region constraints
ALLOWED_CHANNELS = {"SMS", "WhatsApp", "Email", "Other"}
ALLOWED_REGIONS = {"IN", "US", "OTHER"}
ALLOWED_LOSS_VALUES = {"Yes", "No", "Unsure", "", "Not specified", "None reported"}

# Conservative Email Regex
_EMAIL_REGEX = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')

# Top-level submission disclaimer
SUBMISSION_DISCLAIMER = (
    "DRAFT EVIDENCE DOSSIER — Prepared by SHILD AI for your review and manual submission. "
    "No report has been automatically submitted to any government portal, bank, or law enforcement agency."
)

# AI Assessment classification note
AI_CLASSIFICATION_NOTE = (
    "Automated AI triage assessment for user guidance only; not a certified forensic determination or legal proof."
)

# User context source note
USER_CONTEXT_SOURCE_NOTE = "Unverified context provided voluntarily by the user."

# Hardcoded, verified reporting authority guidance allowlists
VERIFIED_REPORTING_GUIDANCE: Dict[str, List[Dict[str, Any]]] = {
    "IN": [
        {
            "authority": "National Cyber Crime Reporting Portal & Helpline 1930",
            "portal_url": "https://www.cybercrime.gov.in",
            "helpline": "1930",
            "recommended_for": "Financial, UPI, or banking fraud",
            "action_steps": "Call 1930 immediately to help freeze fraudulent transfers, then submit an online complaint at cybercrime.gov.in."
        },
        {
            "authority": "Sanchar Saathi — Chakshu Portal",
            "portal_url": "https://sancharsaathi.gov.in/sfc",
            "helpline": None,
            "recommended_for": "Suspected fraud calls, SMS, or WhatsApp messages without financial loss",
            "action_steps": "Department of Telecommunications portal for reporting suspected fraud calls, SMS, or WhatsApp messages when financial loss has not yet occurred."
        }
    ],
    "US": [
        {
            "authority": "FBI Internet Crime Complaint Center (IC3)",
            "portal_url": "https://www.ic3.gov",
            "helpline": None,
            "recommended_for": "Cyber-enabled fraud, BEC, and cryptocurrency scams",
            "action_steps": "Submit an IC3 incident report including transaction hashes, headers, and communications."
        },
        {
            "authority": "FTC ReportFraud",
            "portal_url": "https://reportfraud.ftc.gov",
            "helpline": None,
            "recommended_for": "Imposter, job, and consumer scams",
            "action_steps": "File a consumer report with the FTC to support law enforcement trend tracking."
        },
        {
            "authority": "Carrier Spam Shortcode 7726",
            "portal_url": None,
            "helpline": "7726",
            "recommended_for": "Cellular carrier spam and smishing blocking",
            "action_steps": "Forward suspicious SMS messages to 7726 (SPAM) to alert cellular network security."
        }
    ],
    "OTHER": [
        {
            "authority": "National Cybercrime Authority / Financial Provider",
            "portal_url": None,
            "helpline": None,
            "recommended_for": "Jurisdictional reporting & account protection",
            "action_steps": "No region-specific reporting portal is pre-verified for this selection. Contact your national cybercrime reporting authority or your bank/payment provider's official helpline directly using the phone number printed on the back of your card."
        }
    ]
}


def _deduplicate(items: List[str]) -> List[str]:
    """Preserve order and deduplicate non-empty strings."""
    seen = set()
    result = []
    for item in items:
        if item is None:
            continue
        cleaned = str(item).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _defang_url(url: str) -> str:
    """
    Defang URLs for extracted indicator lists so they are non-clickable.
    http:// -> hxxp://, https:// -> hxxps://
    """
    if not url:
        return ""
    u = url.strip()
    if u.lower().startswith("https://"):
        return "hxxps://" + u[8:]
    elif u.lower().startswith("http://"):
        return "hxxp://" + u[7:]
    elif u.lower().startswith("www."):
        return "hxxp://www." + u[4:]
    return u


def build_smart_report(payload: dict) -> dict:
    """
    Construct a verified, structured incident report dossier from user evidence,
    Phase 1 AI analysis, optional Phase 2 language intelligence, and voluntary context.

    Enforces 5 distinct sections and strict evidentiary integrity:
    1. original_evidence: Exact verbatim message + SHA-256 fingerprint + ISO UTC time.
    2. extracted_indicators: URLs (defanged), phones, emails, amounts, OTPs, transaction IDs.
    3. ai_assessment: Triage summary, red flags, tactics, defensive actions, language intel.
    4. user_context: Voluntary loss declaration, incident time, notes.
    5. reporting_guidance: Static, verified reporting authorities allowlist.
    """
    # 1. Payload type validation
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a JSON object (dict).")

    # 2. Original message extraction & strict size limit validation
    raw_message = payload.get("original_message")
    if raw_message is None:
        raw_message = payload.get("message")

    if not isinstance(raw_message, str) or not raw_message.strip():
        raise ValueError("original_message must be a non-empty string.")

    if len(raw_message) > MAX_MESSAGE_LENGTH:
        raise ValueError(
            f"original_message exceeds maximum allowed length of {MAX_MESSAGE_LENGTH} characters."
        )

    # 3. Channel validation
    raw_channel = payload.get("channel") or payload.get("source") or "Other"
    if not isinstance(raw_channel, str):
        raise ValueError(f"Invalid channel. Must be one of: {', '.join(sorted(ALLOWED_CHANNELS))}.")

    # Match normalized case if permissible
    matched_channel = None
    for ac in ALLOWED_CHANNELS:
        if ac.lower() == raw_channel.strip().lower():
            matched_channel = ac
            break
    if not matched_channel:
        raise ValueError(f"Invalid channel '{raw_channel}'. Must be one of: {', '.join(sorted(ALLOWED_CHANNELS))}.")
    channel = matched_channel

    # 4. Region validation (defaults to "IN")
    raw_region = payload.get("region") or "IN"
    if not isinstance(raw_region, str):
        raise ValueError(f"Invalid region. Must be one of: {', '.join(sorted(ALLOWED_REGIONS))}.")
    region = raw_region.strip().upper()
    if region not in ALLOWED_REGIONS:
        raise ValueError(f"Invalid region '{raw_region}'. Must be one of: {', '.join(sorted(ALLOWED_REGIONS))}.")

    # 5. Analysis (Phase 1) validation
    analysis = payload.get("analysis")
    if not isinstance(analysis, dict):
        raise ValueError("analysis (Phase 1 result dict) is required.")

    # 6. Voluntary user context parsing & bounding
    raw_context = payload.get("user_context")
    if not isinstance(raw_context, dict):
        raw_context = {}

    fin_loss_raw = str(raw_context.get("financial_loss_reported", "")).strip()
    if fin_loss_raw.lower() in ("not specified", "none reported", "none", "not_specified", ""):
        fin_loss = ""
    elif fin_loss_raw.lower() in ("yes", "y", "true"):
        fin_loss = "Yes"
    elif fin_loss_raw.lower() in ("no", "n", "false"):
        fin_loss = "No"
    elif fin_loss_raw.lower() in ("unsure", "pending", "unknown"):
        fin_loss = "Unsure"
    elif fin_loss_raw in ALLOWED_LOSS_VALUES:
        fin_loss = fin_loss_raw
    else:
        fin_loss = ""

    incident_dt = str(raw_context.get("incident_datetime", "")).strip()[:100]
    add_notes = str(raw_context.get("additional_notes", "")).strip()[:2000]

    user_context = {
        "financial_loss_reported": fin_loss,
        "incident_datetime": incident_dt,
        "additional_notes": add_notes,
        "source_note": USER_CONTEXT_SOURCE_NOTE
    }

    # =========================================================================
    # SECTION 1: ORIGINAL EVIDENCE (Exact, immutable, un-defanged, un-trimmed)
    # =========================================================================
    # Compute SHA-256 fingerprint directly from verbatim UTF-8 bytes before any transforms
    sha256_fp = hashlib.sha256(raw_message.encode("utf-8")).hexdigest()
    captured_utc = datetime.now(timezone.utc).isoformat()

    original_evidence = {
        "original_message": raw_message,
        "sha256_fingerprint": sha256_fp,
        "channel": channel,
        "captured_at_utc": captured_utc
    }

    # =========================================================================
    # SECTION 2: EXTRACTED INDICATORS (Defanged URLs, conservative regex)
    # =========================================================================
    # Run conservative entity extraction on original message
    detected_entities = extract_entities(raw_message)

    extracted_urls = []
    extracted_phones = []
    extracted_amounts = []
    extracted_otps = []
    extracted_txns = []

    for entity in detected_entities:
        if entity.entity_type == EntityType.URL:
            extracted_urls.append(_defang_url(entity.value))
        elif entity.entity_type == EntityType.PHONE:
            extracted_phones.append(entity.value)
        elif entity.entity_type == EntityType.AMOUNT:
            extracted_amounts.append(entity.value)
        elif entity.entity_type == EntityType.OTP:
            extracted_otps.append(entity.value)
        elif entity.entity_type == EntityType.TRANSACTION_ID:
            extracted_txns.append(entity.value)

    # Conservative regex extraction for email addresses
    extracted_emails = _EMAIL_REGEX.findall(raw_message)

    # Optional: Merge verified indicators from language_intel without duplicating or fabricating
    raw_lang_intel = payload.get("language_intel")
    if isinstance(raw_lang_intel, dict):
        ev_report = raw_lang_intel.get("entity_validation")
        if isinstance(ev_report, dict):
            pres_entities = ev_report.get("entities", [])
            if isinstance(pres_entities, list):
                for pe in pres_entities:
                    if isinstance(pe, dict):
                        orig_val = pe.get("original_value")
                        etype = pe.get("entity_type")
                        if orig_val and etype:
                            if etype == "url" or etype == EntityType.URL.value:
                                extracted_urls.append(_defang_url(orig_val))
                            elif etype == "phone" or etype == EntityType.PHONE.value:
                                extracted_phones.append(orig_val)
                            elif etype == "amount" or etype == EntityType.AMOUNT.value:
                                extracted_amounts.append(orig_val)
                            elif etype == "otp" or etype == EntityType.OTP.value:
                                extracted_otps.append(orig_val)
                            elif etype == "transaction_id" or etype == EntityType.TRANSACTION_ID.value:
                                extracted_txns.append(orig_val)

    extracted_indicators = {
        "urls": _deduplicate(extracted_urls),
        "phone_numbers": _deduplicate(extracted_phones),
        "email_addresses": _deduplicate(extracted_emails),
        "monetary_amounts": _deduplicate(extracted_amounts),
        "otps_and_codes": _deduplicate(extracted_otps),
        "transaction_ids": _deduplicate(extracted_txns)
    }

    # =========================================================================
    # SECTION 3: AI FORENSIC ASSESSMENT
    # =========================================================================
    risk_level = str(analysis.get("risk_level", "Uncertain")).strip()
    summary = str(analysis.get("summary", "")).strip()

    raw_red_flags = analysis.get("red_flags", [])
    red_flags = [str(rf).strip() for rf in raw_red_flags if str(rf).strip()] if isinstance(raw_red_flags, list) else []

    raw_tactics = analysis.get("manipulation_tactics", [])
    manipulation_tactics = [str(t).strip() for t in raw_tactics if str(t).strip()] if isinstance(raw_tactics, list) else []

    raw_actions = analysis.get("recommended_actions") or analysis.get("recommendations") or []
    recommended_actions = [str(a).strip() for a in raw_actions if str(a).strip()] if isinstance(raw_actions, list) else []

    # Phase 2 Language Intelligence integration (graceful handling if missing or failed)
    lang_available = False
    detected_lang = None
    eng_translation = None

    if isinstance(raw_lang_intel, dict) and raw_lang_intel.get("status") not in ("error", None):
        detected_lang = raw_lang_intel.get("detected_language")
        eng_translation = raw_lang_intel.get("translated_text")
        # Language intelligence is considered available if valid language was detected
        if detected_lang and str(detected_lang).strip() and detected_lang != "Unknown / unsupported":
            lang_available = True
        elif detected_lang:
            lang_available = True

    ai_assessment = {
        "risk_level": risk_level,
        "summary": summary,
        "red_flags": red_flags,
        "manipulation_tactics": manipulation_tactics,
        "recommended_actions": recommended_actions,
        "language_intel_available": lang_available,
        "detected_language": detected_lang,
        "english_translation": eng_translation,
        "classification_note": AI_CLASSIFICATION_NOTE
    }

    # =========================================================================
    # SECTION 5: VERIFIED REPORTING GUIDANCE (Static allowlist only)
    # =========================================================================
    guidance = VERIFIED_REPORTING_GUIDANCE.get(region, VERIFIED_REPORTING_GUIDANCE["OTHER"])

    # Complete Report Document
    report = {
        "submission_disclaimer": SUBMISSION_DISCLAIMER,
        "region": region,
        "original_evidence": original_evidence,
        "extracted_indicators": extracted_indicators,
        "ai_assessment": ai_assessment,
        "user_context": user_context,
        "reporting_guidance": guidance
    }

    return report


# =============================================================================
# IN-MEMORY FORENSIC PDF GENERATION (FPDF2)
# =============================================================================

class PDFResult(bytes):
    """
    Subclass of bytes holding in-memory PDF data and metadata.
    Enables callers to either:
      1) Treat the return value as bytes directly (e.g. Response(pdf_bytes, ...))
      2) Unpack as a 2-tuple: pdf_bytes, meta = generate_smart_report_pdf(...)
    """
    def __new__(cls, pdf_bytes: bytes, metadata: dict = None):
        obj = super().__new__(cls, pdf_bytes)
        obj.metadata = metadata or {}
        return obj

    def __iter__(self):
        yield bytes(self)
        yield self.metadata


class _ForensicReportPDF(FPDF):
    """Clean white-paper forensic report PDF generator."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.report_font = "helvetica"
        self.report_font_b = "helvetica"
        self.is_unicode_capable = False

    def footer(self):
        self.set_y(-11)
        if self.is_unicode_capable:
            self.set_font(self.report_font, size=7.5)
        else:
            self.set_font("helvetica", "I", 7.5)
        self.set_text_color(110, 120, 135)
        page_str = f"SHILD AI Evidence Dossier  |  Page {self.page_no()}/{{nb}}  |  Not an official filing"
        self.cell(0, 7, page_str, align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _find_and_register_font(pdf: _ForensicReportPDF) -> bool:
    """
    Attempt to locate and register a real Unicode TrueType font from the host OS.
    Checks candidate system paths for Kohinoor, Arial Unicode, Devanagari, or DejaVu.
    """
    candidate_paths = [
        # macOS Fonts
        "/System/Library/Fonts/Kohinoor.ttc",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        "/Library/Fonts/Arial Unicode.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        # Linux Fonts
        "/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        # Windows Fonts
        "C:\\Windows\\Fonts\\Nirmala.ttf",
        "C:\\Windows\\Fonts\\arialuni.ttf",
        "C:\\Windows\\Fonts\\arial.ttf"
    ]

    for path in candidate_paths:
        if os.path.exists(path):
            try:
                pdf.add_font("ForensicUnicode", "", path)
                pdf.report_font = "ForensicUnicode"
                pdf.report_font_b = "ForensicUnicode"
                pdf.is_unicode_capable = True
                return True
            except Exception:
                continue

    # Fallback to built-in Helvetica
    pdf.report_font = "helvetica"
    pdf.report_font_b = "helvetica"
    pdf.is_unicode_capable = False
    return False


def _safe_pdf_text(text: Optional[str], is_unicode: bool) -> str:
    """
    Ensure text renders cleanly in FPDF without raising UnicodeEncodeError.
    When a full Unicode font is available, retains full text.
    When falling back to core Latin-1 fonts, safely encodes text with honest replacement.
    """
    if text is None:
        return ""
    s = str(text)
    if is_unicode:
        return s
    # Latin-1 fallback: convert non-latin characters safely to prevent crash
    # Common substitutions
    s = s.replace("₹", "Rs. ").replace("—", "-").replace("–", "-")
    s = s.replace("“", '"').replace("”", '"').replace("’", "'").replace("‘", "'")
    return s.encode("latin-1", "replace").decode("latin-1")


def generate_smart_report_pdf(report: dict) -> PDFResult:
    """
    Generate a clean, structured, white-paper forensic PDF completely in memory (io.BytesIO).
    Strictly zero disk writes.

    Returns a PDFResult instance (subclass of bytes) containing the raw PDF bytes
    and a metadata dictionary describing font capabilities and page counts.
    """
    pdf = _ForensicReportPDF(orientation="P", unit="mm", format="A4")
    pdf.set_margins(12, 10, 12)
    pdf.set_auto_page_break(auto=True, margin=13)
    pdf.alias_nb_pages()

    is_unicode = _find_and_register_font(pdf)

    pdf.add_page()
    left_x = 12
    margin_w = 186  # Symmetric printable width (210 - 2*12)

    def txt(s: Optional[str]) -> str:
        return _safe_pdf_text(s, is_unicode)

    def ensure_space(needed_mm: float) -> None:
        if pdf.will_page_break(needed_mm):
            pdf.add_page()

    font_reg = pdf.report_font
    font_bold = pdf.report_font_b

    # =========================================================================
    # HEADER SECTION
    # =========================================================================
    pdf.set_font(font_bold, size=16 if not is_unicode else 15)
    pdf.set_text_color(15, 25, 45)  # Navy dark
    pdf.cell(margin_w, 7, txt("SHILD AI — EVIDENCE DOSSIER"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font(font_reg, size=8.5)
    pdf.set_text_color(90, 100, 115)
    pdf.cell(margin_w, 4.2, txt("Automated Cyber Scam Deconstruction & Evidentiary Organizer"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Decorative separator line
    pdf.set_draw_color(61, 160, 210)
    pdf.set_line_width(0.6)
    pdf.line(left_x, pdf.get_y() + 1.5, left_x + margin_w, pdf.get_y() + 1.5)
    pdf.set_y(pdf.get_y() + 3)

    # Disclaimer Callout Box
    pdf.set_fill_color(245, 247, 250)
    pdf.set_draw_color(210, 218, 228)
    pdf.set_line_width(0.3)
    pdf.set_font(font_bold, size=7.5)
    pdf.set_text_color(180, 40, 40)
    disclaimer_text = txt(report.get("submission_disclaimer", SUBMISSION_DISCLAIMER))
    pdf.multi_cell(margin_w, 3.8, disclaimer_text, border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)

    # Unicode Fallback Notice Banner (if host OS lacks TrueType Unicode font)
    if not is_unicode:
        pdf.set_fill_color(254, 243, 199)
        pdf.set_draw_color(245, 158, 11)
        pdf.set_text_color(146, 64, 14)
        pdf.set_font(font_reg, size=7.2)
        fallback_banner = (
            "NOTICE: Full Unicode/Devanagari glyph shaping is limited in this server environment. "
            "For native OS rendering and non-Latin scripts, use the browser 'Print / Save as PDF' option."
        )
        pdf.multi_cell(margin_w, 3.6, fallback_banner, border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

    # =========================================================================
    # SECTION 1: ORIGINAL EVIDENCE & VERIFICATION
    # =========================================================================
    ev = report.get("original_evidence", {})

    ensure_space(22)
    pdf.set_font(font_bold, size=10)
    pdf.set_text_color(17, 31, 53)
    pdf.cell(margin_w, 5.8, txt("1. ORIGINAL EVIDENCE & CRYPTOGRAPHIC VERIFICATION"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font(font_reg, size=8)
    pdf.set_text_color(70, 80, 95)

    sha256 = ev.get("sha256_fingerprint", "")
    ch = ev.get("channel", "Unknown")
    captured = ev.get("captured_at_utc", "")

    pdf.cell(34, 4.2, txt("SHA-256 Fingerprint:"), new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.set_font("courier", size=7.2)
    pdf.cell(margin_w - 34, 4.2, sha256, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font(font_reg, size=8)
    pdf.cell(34, 4.2, txt("Delivery Channel:"), new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.set_font(font_bold, size=8)
    pdf.cell(48, 4.2, txt(ch), new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.set_font(font_reg, size=8)
    pdf.cell(30, 4.2, txt("Captured At (UTC):"), new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(margin_w - 112, 4.2, txt(captured), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(0.5)
    pdf.set_font(font_bold, size=7.8)
    pdf.set_text_color(60, 70, 85)
    pdf.cell(margin_w, 4, txt("Verbatim Input Message (Strictly Unmodified):"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(226, 232, 240)
    pdf.set_text_color(20, 25, 35)
    pdf.set_font(font_reg, size=8)
    orig_msg = txt(ev.get("original_message", ""))
    pdf.multi_cell(margin_w, 3.8, orig_msg, border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)

    # =========================================================================
    # SECTION 2: EXTRACTED THREAT INDICATORS (COMPACT 2-COLUMN GRID)
    # =========================================================================
    indicators = report.get("extracted_indicators", {})

    ensure_space(18)
    pdf.set_font(font_bold, size=10)
    pdf.set_text_color(17, 31, 53)
    pdf.cell(margin_w, 5.8, txt("2. EXTRACTED THREAT INDICATORS (DEFANGED)"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    indicator_categories = [
        ("Defanged Web Addresses (URLs)", indicators.get("urls", [])),
        ("Phone Numbers & Shortcodes", indicators.get("phone_numbers", [])),
        ("Email Addresses", indicators.get("email_addresses", [])),
        ("Monetary Amounts Mentioned", indicators.get("monetary_amounts", [])),
        ("Verification Codes / OTPs", indicators.get("otps_and_codes", [])),
        ("Transaction & Reference IDs", indicators.get("transaction_ids", []))
    ]

    populated_cats = [(title, items) for title, items in indicator_categories if items]
    if populated_cats:
        col_gap = 4.0
        col_w = (margin_w - col_gap) / 2.0
        for idx in range(0, len(populated_cats), 2):
            pair = populated_cats[idx:idx + 2]
            # Estimate row height to avoid splitting a 2-column indicator pair across pages
            max_lines = max(
                1 + sum(max(1, (len(str(itm)) // 42) + 1) for itm in items)
                for _, items in pair
            )
            ensure_space(min(60.0, max_lines * 4.0 + 3.0))
            row_start_y = pdf.get_y()
            row_end_y = row_start_y

            for col_idx, (cat_title, items) in enumerate(pair):
                col_x = left_x + col_idx * (col_w + col_gap)
                pdf.set_xy(col_x, row_start_y)
                pdf.set_font(font_bold, size=7.8)
                pdf.set_text_color(50, 60, 75)
                pdf.multi_cell(col_w, 3.8, txt(f"• {cat_title}:"), new_x=XPos.LEFT, new_y=YPos.NEXT)

                pdf.set_font(font_reg, size=7.5)
                pdf.set_text_color(30, 40, 55)
                for itm in items:
                    pdf.set_x(col_x + 2)
                    pdf.multi_cell(col_w - 2, 3.5, txt(f"- {itm}"), new_x=XPos.LEFT, new_y=YPos.NEXT)

                if pdf.get_y() > row_end_y:
                    row_end_y = pdf.get_y()

            pdf.set_xy(left_x, row_end_y + 1.0)
    else:
        pdf.set_font(font_reg, size=8)
        pdf.set_text_color(110, 120, 135)
        pdf.cell(margin_w, 4.5, txt("No explicit structured indicators (URLs, phone numbers, codes, or amounts) were detected."), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(1.5)

    # =========================================================================
    # SECTION 3: AI FORENSIC ASSESSMENT
    # =========================================================================
    ai = report.get("ai_assessment", {})

    ensure_space(22)
    pdf.set_font(font_bold, size=10)
    pdf.set_text_color(17, 31, 53)
    pdf.cell(margin_w, 5.8, txt("3. AI FORENSIC ASSESSMENT (GOOGLE GEMMA 4)"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Risk Level Box
    risk = ai.get("risk_level", "Uncertain").upper()
    if "HIGH" in risk:
        pdf.set_fill_color(254, 226, 226)
        pdf.set_text_color(185, 28, 28)
    elif "MED" in risk:
        pdf.set_fill_color(254, 243, 199)
        pdf.set_text_color(180, 83, 9)
    elif "LOW" in risk:
        pdf.set_fill_color(209, 250, 229)
        pdf.set_text_color(6, 95, 70)
    else:
        pdf.set_fill_color(243, 244, 246)
        pdf.set_text_color(75, 85, 99)

    pdf.set_font(font_bold, size=8.5)
    pdf.cell(margin_w, 5.2, txt(f"  ASSESSED RISK LEVEL: {risk}"), fill=True, border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(0.8)

    # Executive Summary
    pdf.set_font(font_bold, size=8)
    pdf.set_text_color(50, 60, 75)
    pdf.cell(margin_w, 4.2, txt("Executive Threat Summary:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(font_reg, size=7.8)
    pdf.set_text_color(30, 40, 55)
    pdf.multi_cell(margin_w, 3.8, txt(ai.get("summary", "No summary provided.")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)

    # Red Flags
    red_flags = ai.get("red_flags", [])
    if red_flags:
        ensure_space(10)
        pdf.set_font(font_bold, size=8)
        pdf.set_text_color(185, 28, 28)
        pdf.cell(margin_w, 4.2, txt("Suspicious Red Flags & Urgency Cues:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font(font_reg, size=7.8)
        pdf.set_text_color(40, 50, 65)
        for rf in red_flags:
            pdf.cell(4.5, 3.7, txt("•"), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.multi_cell(margin_w - 4.5, 3.7, txt(rf), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(0.8)

    # Manipulation Tactics
    tactics = ai.get("manipulation_tactics", [])
    if tactics:
        ensure_space(10)
        pdf.set_font(font_bold, size=8)
        pdf.set_text_color(124, 58, 237)
        pdf.cell(margin_w, 4.2, txt("Psychological Manipulation Tactics:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font(font_reg, size=7.8)
        pdf.set_text_color(40, 50, 65)
        for tct in tactics:
            pdf.cell(4.5, 3.7, txt("•"), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.multi_cell(margin_w - 4.5, 3.7, txt(tct), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(0.8)

    # Recommended Defensive Actions
    actions = ai.get("recommended_actions", [])
    if actions:
        ensure_space(10)
        pdf.set_font(font_bold, size=8)
        pdf.set_text_color(5, 120, 85)
        pdf.cell(margin_w, 4.2, txt("Recommended Defensive Safety Actions:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font(font_reg, size=7.8)
        pdf.set_text_color(40, 50, 65)
        for act in actions:
            pdf.cell(5, 3.7, txt("[ ]"), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.multi_cell(margin_w - 5, 3.7, txt(act), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(0.8)

    # Language Intelligence
    if ai.get("language_intel_available"):
        ensure_space(14)
        det_lang = ai.get("detected_language")
        translation = ai.get("english_translation")
        pdf.set_font(font_bold, size=8)
        pdf.set_text_color(50, 60, 75)
        pdf.cell(margin_w, 4.2, txt(f"Language Intelligence: Detected Language — {det_lang}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if translation:
            pdf.set_font(font_reg, size=7.8)
            pdf.set_text_color(40, 50, 65)
            pdf.cell(margin_w, 4, txt("Faithful English Forensic Translation:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_fill_color(248, 250, 252)
            pdf.multi_cell(margin_w, 3.7, txt(translation), border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(0.8)

    pdf.set_font(font_reg, size=7.2)
    pdf.set_text_color(120, 130, 145)
    pdf.cell(margin_w, 3.8, txt(ai.get("classification_note", AI_CLASSIFICATION_NOTE)), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1.8)

    # =========================================================================
    # SECTION 4: USER CONTEXT (VOLUNTARY & UNVERIFIED)
    # =========================================================================
    uc = report.get("user_context", {})

    ensure_space(22)
    pdf.set_font(font_bold, size=10)
    pdf.set_text_color(17, 31, 53)
    pdf.cell(margin_w, 5.8, txt("4. VOLUNTARY USER CONTEXT (UNVERIFIED)"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font(font_reg, size=7.5)
    pdf.set_text_color(100, 110, 125)
    pdf.cell(margin_w, 3.6, txt(uc.get("source_note", USER_CONTEXT_SOURCE_NOTE)), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(0.5)

    loss = uc.get("financial_loss_reported") or "None reported"
    dt_str = uc.get("incident_datetime") or "Not specified"
    notes = uc.get("additional_notes") or "None provided."

    pdf.set_font(font_bold, size=8)
    pdf.set_text_color(50, 60, 75)
    pdf.cell(44, 4.2, txt("Financial Loss Reported:"), new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.set_font(font_reg, size=8)
    pdf.cell(48, 4.2, txt(loss), new_x=XPos.RIGHT, new_y=YPos.TOP)

    pdf.set_font(font_bold, size=8)
    pdf.cell(36, 4.2, txt("Incident Date / Time:"), new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.set_font(font_reg, size=8)
    pdf.cell(margin_w - 128, 4.2, txt(dt_str), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font(font_bold, size=8)
    pdf.cell(margin_w, 4.2, txt("Additional User Notes:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(font_reg, size=7.8)
    pdf.multi_cell(margin_w, 3.7, txt(notes), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1.8)

    # =========================================================================
    # SECTION 5: VERIFIED REPORTING GUIDANCE
    # =========================================================================
    guidance = report.get("reporting_guidance", [])
    region = report.get("region", "IN")

    ensure_space(24)
    pdf.set_font(font_bold, size=10)
    pdf.set_text_color(17, 31, 53)
    pdf.cell(margin_w, 5.8, txt(f"5. VERIFIED REPORTING GUIDANCE (REGION: {region})"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    for g in guidance:
        ensure_space(18)
        auth = g.get("authority", "Official Authority")
        portal = g.get("portal_url")
        helpline = g.get("helpline")
        rec_for = g.get("recommended_for", "")
        steps = g.get("action_steps", "")

        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(203, 213, 225)
        pdf.set_font(font_bold, size=8.5)
        pdf.set_text_color(30, 58, 138)  # Deep blue
        header_line = f"• {auth}"
        if helpline:
            header_line += f"  (Helpline: {helpline})"
        pdf.cell(margin_w, 4.8, txt(header_line), fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        pdf.set_font(font_reg, size=7.8)
        pdf.set_text_color(50, 60, 75)
        if portal:
            pdf.cell(6, 3.7, "", new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font(font_bold, size=7.8)
            pdf.cell(18, 3.7, txt("Portal:"), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font(font_reg, size=7.8)
            pdf.multi_cell(margin_w - 24, 3.7, txt(portal), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        if rec_for:
            pdf.cell(6, 3.7, "", new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font(font_bold, size=7.8)
            pdf.cell(18, 3.7, txt("Purpose:"), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font(font_reg, size=7.8)
            pdf.multi_cell(margin_w - 24, 3.7, txt(rec_for), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        if steps:
            pdf.cell(6, 3.7, "", new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font(font_bold, size=7.8)
            pdf.cell(18, 3.7, txt("Action:"), new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_font(font_reg, size=7.8)
            pdf.multi_cell(margin_w - 24, 3.7, txt(steps), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        pdf.ln(1.2)

    # In-memory byte extraction via io.BytesIO
    buf = io.BytesIO()
    pdf.output(buf)
    pdf_bytes = buf.getvalue()

    metadata = {
        "is_unicode_capable": is_unicode,
        "font_family": pdf.report_font,
        "pages": pdf.page_no(),
        "byte_size": len(pdf_bytes)
    }

    return PDFResult(pdf_bytes, metadata)
