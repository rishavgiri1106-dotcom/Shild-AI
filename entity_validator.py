"""
SHILD AI - Entity Extraction & Preservation Validation Utility
Module: entity_validator.py

Provides conservative extraction and validation of critical entities
(URLs, phone numbers, monetary amounts, OTP-like codes, transaction IDs)
across English, Hindi, Spanish, and mixed-language messages.

Design Principles:
1. Conservative Extraction: Avoid false positives on plain integers, dates,
   years, and abbreviations. Require explicit symbols, codes, or keywords.
2. Read-Only Integrity: Never mutate the original or translated messages.
3. Explicit Mismatch Reporting: Report discrepancies clearly without inventing
   or silently rewriting entities.
4. Non-Destructive: Intended to operate independently or alongside inference pipelines.
5. Entity Normalization Isolation: Never allow plain numbers, durations, or
   concatenated digit streams to falsely establish entity preservation.

Known Limitations (by design):
- Unformatted 10-digit US phone numbers without dashes or labels (e.g. 2125551234)
  are conservatively excluded to prevent false positives on raw database IDs or integers.
"""

import re
from enum import Enum
from typing import List, Optional, Tuple, Set
from pydantic import BaseModel, Field


class EntityType(str, Enum):
    URL = "url"
    PHONE = "phone"
    AMOUNT = "amount"
    OTP = "otp"
    TRANSACTION_ID = "transaction_id"


class EntityStatus(str, Enum):
    PRESERVED = "preserved"
    MODIFIED = "modified"
    OMITTED = "omitted"


class ExtractedEntity(BaseModel):
    """An entity detected in the original message text."""
    entity_type: EntityType
    value: str
    start_pos: int
    end_pos: int
    context: Optional[str] = None


class PreservedEntity(BaseModel):
    """Evaluation result for an entity comparing original vs translated text."""
    entity_type: EntityType
    original_value: str
    translated_value: Optional[str] = None
    status: EntityStatus
    warning: Optional[str] = None


class ValidationResult(BaseModel):
    """Comprehensive entity preservation validation report."""
    total_entities: int = 0
    preserved_count: int = 0
    all_preserved: bool = True
    entities: List[PreservedEntity] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    summary: str = ""


# ============================================================================
# CONSERVATIVE REGEX PATTERNS
# ============================================================================

# Trailing punctuation to strip from extracted URLs
_URL_TRAILING_PUNCT = ".,;:!?)]>'\""

# 1. URLs with explicit scheme (http://, https://) or www. prefix
_SCHEME_URL_REGEX = re.compile(
    r'(?i)\b(?:https?://|www\.)[a-zA-Z0-9][-a-zA-Z0-9@:%._+~#=]{0,256}'
    r'(?:\.[a-zA-Z0-9()]{1,6})?\b(?:[-a-zA-Z0-9()@:%_+.~#?&/=]*)'
)

# 2. URLs without scheme but with recognized security/scam-relevant TLDs and path or explicit dot
_RECOGNIZED_TLDS = (
    r'(?:com|org|net|edu|gov|io|ai|in|es|co|xyz|info|biz|me|online|site|top|live|club|vip|icu|app|dev|link)'
)
_TLD_URL_REGEX = re.compile(
    rf'(?i)\b[a-zA-Z0-9][-a-zA-Z0-9]{{0,62}}\.{_RECOGNIZED_TLDS}'
    r'(?:/[a-zA-Z0-9\-._~:/?#[\]@!$&\'()*+,;=%]*)?'
)

# Known benign abbreviations with dots that should NEVER be treated as URLs
_BENIGN_ABBREVIATIONS = {
    "e.g.", "i.e.", "p.m.", "a.m.", "etc.", "vs.", "v1.", "v2.", "v3.", "no.", "dr.", "mr.", "mrs.", "st."
}

# 3. Monetary Amounts
# Matches explicit currency symbols (prefix and suffix, including European € formats):
# - $492.10, $30, €15.99, ₹5,000, 492,10 €, 30 $
# - Range: $250-$600, $250 - $600, $250 – $600, $250 to $600
# - Currency codes (prefix and suffix, including European 1.250,50 EUR):
# - 250 USDT, 30 USDT, 5000 INR, 1.250,50 EUR, 492.10 USD
# - Suffix currency ranges: 250-600 USDT, 250 – 600 USDT, 100 - 500 USD, 50 to 100 EUR
# - Hindi prefixes and terms: Rs. 500, Rs 500, INR 5000, 1200 रुपये, 500 रु., Rs. 500-1000
_CURRENCY_PATTERN = re.compile(
    r'(?i)'
    r'(?:[\$₹€£]\s?(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?(?:\s*(?:[-–—]|to|तक)\s*[\$₹€£]?\s*(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?)?)'
    r'|'
    r'(?:(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?(?:\s*(?:[-–—]|to|तक)\s*(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?)?\s?[\$₹€£])'
    r'|'
    r'(?:(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?(?:\s*(?:[-–—]|to|तक)\s*(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?)?\s?(?:USDT|USD|EUR|GBP|INR|CAD|AUD|pesos|rupees|रुपये|रु\.?)(?:\b|\s|$))'
    r'|'
    r'(?:\b(?:rs\.?|inr|usd|eur|gbp)\s?(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?(?:\s*(?:[-–—]|to|तक)\s*(?:rs\.?|inr|usd|eur|gbp)?\s*(?:\d{1,3}(?:[.,]\d{3})*|\d+)(?:[.,]\d{1,2})?)?)'
)

# 4. OTP-like verification codes (Conservative: STRICTLY requires proximity context keyword)
# Supports compound phrases like:
# "Your OTP code is 123456", "Your verification code is 123456",
# "Su código de seguridad es 123456", "आपका ओटीपी कोड 123456 है"
_OTP_KEYWORD_PREFIX_REGEX = re.compile(
    r'(?i)(?:otp|c[oó]digo(?:\s+de\s+(?:verificaci[oó]n|seguridad))?|verification\s+(?:code|pin)|'
    r'security\s+code|one-time\s+password|passcode|clave|ओटीपी|पिन)'
    r'(?:[\s:=-]+(?:code|pin|number|no\.?|कोड)?[\s:=-]*(?:is|es|है)?[\s:=-]*)'
    r'([0-9]{4,8}|(?=[A-Z0-9]*\d)[A-Z0-9]{4,8})\b'
)

_OTP_KEYWORD_SUFFIX_REGEX = re.compile(
    r'(?i)\b([0-9]{4,8})\b[\s]+(?:is\s+your\s+(?:otp|code|verification\s+code|security\s+code)|'
    r'आपका\s+ओटीपी\s+(?:कोड\s+)?है|es\s+su\s+c[oó]digo)'
)

# 5. SMS Sender / Service Short Codes (Conservative: strictly requires sender/destination keywords, 5-6 digits)
# Matches: "From: 55201", "Sender: 84848", "SMS from 55201", "Text STOP to 84848", "Reply to 55201", "short code 84848"
_SHORT_CODE_REGEX = re.compile(
    r'(?i)\b(?:from|sender|sms\s+from|text\s+[a-z0-9]+\s+to|reply\s+to|short\s*code|shortcode|service\s*code)'
    r'[\s:=-]+([0-9]{5,6})\b'
)

# 6. Transaction IDs & Reference Numbers (Conservative: requires ref/txn keyword)
_TXN_ID_REGEX = re.compile(
    r'(?i)\b(?:txn(?:id)?|transaction\s*(?:id|no|#)?|ref(?:erence)?\s*(?:id|no|#)?|utr)[\s:=-]+([A-Z0-9_-]{5,30})\b'
)

# 7. Phone Numbers (Conservative: requires international +, standard parens/dashes, or Indian 10-digit)
# Matches +1-555-019-2834, (555) 019-2834, 555-0192, +91 9876543210, +34 912 345 678
_INTL_PHONE_REGEX = re.compile(
    r'(?:\+\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)?\d{3,4}[-.\s]?\d{3,4}\b'
)

# Indian 10-digit mobile phone numbers starting with 6-9
_INDIAN_MOBILE_REGEX = re.compile(
    r'(?:\+91[-.\s]?)?\b[6-9]\d{9}\b'
)

# Phone number with explicit label prefix (e.g. Call: 9876543210, Contact us at 555-0192)
_LABELED_PHONE_REGEX = re.compile(
    r'(?i)(?:call(?:\s+us)?(?:\s+at)?|contact(?:\s+us)?(?:\s+at)?|ph|phone|tel|whatsapp|mobile|संपर्क\s+करें|llamar|teléfono)[\s:=-]+([+0-9\s().-]{7,20})\b'
)


# ============================================================================
# HELPER EXTRACTION & NORMALIZATION FUNCTIONS
# ============================================================================

def _clean_url(url: str) -> str:
    """Trim sentence punctuation from the tail of an extracted URL."""
    cleaned = url.strip()
    while cleaned and cleaned[-1] in _URL_TRAILING_PUNCT:
        cleaned = cleaned[:-1]
    return cleaned


def _is_benign_token(token: str) -> bool:
    """Check if token is a common abbreviation or date component."""
    t_lower = token.lower().strip()
    if t_lower in _BENIGN_ABBREVIATIONS:
        return True
    # Year-like number (e.g. 1990-2030) without currency/OTP keyword
    if re.fullmatch(r'(?:19|20)\d{2}', t_lower):
        return True
    return False


def _digits_only(s: str) -> str:
    """Return only decimal digits from a string."""
    return re.sub(r'\D', '', s)


def _parse_amount_number(s: str) -> Optional[float]:
    """
    Parse a numeric currency amount string into a float, correctly handling
    both European (1.250,50 EUR or 492,10 €) and US (1,250.50 USD or $492.10) conventions.
    """
    # Extract first continuous numeric/separator cluster
    m = re.search(r'(\d+(?:[.,]\d+)*)', s)
    if not m:
        return None
    num_str = m.group(1)

    # Case 1: Both period and comma are present
    if "." in num_str and "," in num_str:
        last_dot = num_str.rfind(".")
        last_comma = num_str.rfind(",")
        if last_comma > last_dot:
            # European: 1.250,50 -> thousands is ., decimal is ,
            clean = num_str.replace(".", "").replace(",", ".")
        else:
            # US: 1,250.50 -> thousands is ,, decimal is .
            clean = num_str.replace(",", "")
    elif "," in num_str:
        parts = num_str.split(",")
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            # European decimal comma: 492,10 or 30,5
            clean = num_str.replace(",", ".")
        else:
            # Thousands comma: 5,000 or 10,000,000
            clean = num_str.replace(",", "")
    elif "." in num_str:
        parts = num_str.split(".")
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            # US decimal period: 492.10 or 30.5
            clean = num_str
        elif len(parts) == 2 and len(parts[1]) == 3 and ("€" in s or "eur" in s.lower()):
            # European thousands period: 1.250 €
            clean = num_str.replace(".", "")
        else:
            clean = num_str.replace(".", "")
    else:
        clean = num_str

    try:
        return float(clean)
    except ValueError:
        return None


def _parse_amount_range(s: str) -> Tuple[Optional[float], Optional[float]]:
    """
    Parse a monetary amount string into (low, high) float values.
    For single amounts, returns (value, None).
    For ranges (e.g. 250-600 USDT, $250-$600, 50 to 100 EUR), returns (250.0, 600.0).
    """
    # Check for range separator between digits (hyphen, en-dash, em-dash, 'to', or Hindi 'तक')
    m = re.search(r'(\d+(?:[.,]\d+)*)\s*(?:[-–—]|\bto\b|तक)\s*([\$₹€£]?\s*\d+(?:[.,]\d+)*)', s, re.IGNORECASE)
    if m:
        first_num = _parse_amount_number(m.group(1))
        second_num = _parse_amount_number(m.group(2))
        if first_num is not None and second_num is not None:
            return min(first_num, second_num), max(first_num, second_num)

    single = _parse_amount_number(s)
    return single, None


def _normalize_amount(amt: str) -> Tuple[Optional[float], Optional[float], Optional[str]]:
    """Extract numeric range (low, high) and normalized currency category for flexible matching."""
    clean = amt.replace(" ", "").lower()
    low, high = _parse_amount_range(amt)

    # Identify currency category
    curr = None
    if "$" in clean or "usd" in clean or "dollar" in clean:
        curr = "usd"
    elif "₹" in clean or "rs" in clean or "inr" in clean or "रुपये" in clean or "रु" in clean:
        curr = "inr"
    elif "€" in clean or "eur" in clean or "euro" in clean:
        curr = "eur"
    elif "£" in clean or "gbp" in clean or "pound" in clean:
        curr = "gbp"
    elif "usdt" in clean or "tether" in clean:
        curr = "usdt"
    elif "peso" in clean:
        curr = "pesos"

    return low, high, curr


def _currencies_compatible(c1: Optional[str], c2: Optional[str]) -> bool:
    """Check if two currency categories are compatible or equivalent."""
    if not c1 or not c2:
        return True
    return c1 == c2


def extract_entities(text: str) -> List[ExtractedEntity]:
    """
    Conservatively extract critical entities from text without modifying the input.
    Returns a deduplicated list of ExtractedEntity objects sorted by start position.
    
    Categories:
    - URL: Scheme/domain web addresses
    - AMOUNT: Currency amounts with symbols, codes, or Hindi terms
    - OTP: 4-8 digit verification codes with explicit OTP context
    - TRANSACTION_ID: Transaction IDs or reference numbers with ref keywords
    - PHONE: Domestic and international phone numbers
    """
    if not text or not isinstance(text, str):
        return []

    entities: List[ExtractedEntity] = []
    # Track occupied character spans to prevent overlapping conflicting entities
    occupied_spans: List[Tuple[int, int]] = []

    def spans_overlap(start: int, end: int) -> bool:
        for o_start, o_end in occupied_spans:
            if not (end <= o_start or start >= o_end):
                return True
        return False

    def add_entity(entity_type: EntityType, value: str, start: int, end: int, context: Optional[str] = None):
        if not spans_overlap(start, end):
            occupied_spans.append((start, end))
            entities.append(ExtractedEntity(
                entity_type=entity_type,
                value=value,
                start_pos=start,
                end_pos=end,
                context=context
            ))

    # 1. URLs (Highest priority: avoid phone or amount matching inside URLs)
    for pattern in (_SCHEME_URL_REGEX, _TLD_URL_REGEX):
        for match in pattern.finditer(text):
            raw_url = match.group(0)
            cleaned_url = _clean_url(raw_url)
            start = match.start()
            end = start + len(cleaned_url)

            # Filter benign abbreviations (e.g. "e.g.", "i.e.")
            if _is_benign_token(cleaned_url):
                continue

            # Avoid single words with dots unless scheme or recognized TLD is present
            if cleaned_url.startswith("http") or cleaned_url.startswith("www."):
                add_entity(EntityType.URL, cleaned_url, start, end)
            else:
                # Check for recognized TLD
                parts = cleaned_url.split("/")
                domain_part = parts[0]
                tld = domain_part.split(".")[-1].lower() if "." in domain_part else ""
                if tld in ("com", "org", "net", "edu", "gov", "io", "ai", "in", "es", "co", "xyz", "info", "biz", "me", "online", "site", "top", "live", "club", "vip", "icu", "app", "dev", "link"):
                    add_entity(EntityType.URL, cleaned_url, start, end)

    # 2. Monetary Amounts (Supports US and European formats, prefix/suffix symbols)
    for match in _CURRENCY_PATTERN.finditer(text):
        val = match.group(0).strip()
        add_entity(EntityType.AMOUNT, val, match.start(), match.end())

    # 3. OTP-like Codes (Strictly contextual)
    for match in _OTP_KEYWORD_PREFIX_REGEX.finditer(text):
        code = match.group(1).strip()
        code_start = match.start(1)
        code_end = match.end(1)
        add_entity(EntityType.OTP, code, code_start, code_end, context="prefix_keyword")

    for match in _OTP_KEYWORD_SUFFIX_REGEX.finditer(text):
        code = match.group(1).strip()
        code_start = match.start(1)
        code_end = match.end(1)
        add_entity(EntityType.OTP, code, code_start, code_end, context="suffix_keyword")

    # 4. SMS Sender / Service Short Codes (Contextual 5-6 digit service numbers)
    for match in _SHORT_CODE_REGEX.finditer(text):
        sc = match.group(1).strip()
        sc_start = match.start(1)
        sc_end = match.end(1)
        add_entity(EntityType.PHONE, sc, sc_start, sc_end, context="short_code")

    # 5. Transaction IDs
    for match in _TXN_ID_REGEX.finditer(text):
        txn_id = match.group(1).strip()
        add_entity(EntityType.TRANSACTION_ID, txn_id, match.start(1), match.end(1))

    # 5. Phone Numbers
    # Labeled phones first (accounting for stripped whitespace in span bounds)
    for match in _LABELED_PHONE_REGEX.finditer(text):
        raw_val = match.group(1).strip()
        digits = _digits_only(raw_val)
        if 7 <= len(digits) <= 15:
            offset = match.group(1).find(raw_val)
            val_start = match.start(1) + offset
            val_end = val_start + len(raw_val)
            add_entity(EntityType.PHONE, raw_val, val_start, val_end, context="labeled")

    # Indian 10-digit mobile phones
    for match in _INDIAN_MOBILE_REGEX.finditer(text):
        raw_val = match.group(0).strip()
        digits = _digits_only(raw_val)
        if 10 <= len(digits) <= 12:
            add_entity(EntityType.PHONE, raw_val, match.start(), match.end(), context="indian_mobile")

    # Standard international / formatted phones
    for match in _INTL_PHONE_REGEX.finditer(text):
        raw_val = match.group(0).strip()
        digits = _digits_only(raw_val)
        # Avoid dates like 2026-11-19
        if "-" in raw_val:
            parts = raw_val.split("-")
            if len(parts) == 3 and len(parts[0]) == 4 and len(parts[1]) <= 2 and len(parts[2]) <= 2:
                continue
        if 7 <= len(digits) <= 15 and not spans_overlap(match.start(), match.end()):
            add_entity(EntityType.PHONE, raw_val, match.start(), match.end())

    # Sort entities by start position in original text
    entities.sort(key=lambda e: e.start_pos)
    return entities


# ============================================================================
# ENTITY PRESERVATION VALIDATION
# ============================================================================

def validate_preserved_entities(original_text: str, translated_text: Optional[str]) -> ValidationResult:
    """
    Compare original text and translated text conservatively.
    
    Rules:
    - Never modifies original_text or translated_text.
    - If translated_text is None or empty, flags all original entities as omitted.
    - URLs: Exact match or case-insensitive domain + path match.
    - Phone Numbers: Matches isolated candidate tokens; never concatenates digits across sentences.
    - Monetary Amounts: Matches extracted AMOUNT entities with compatible currency and numeric values;
      plain numbers, durations, or counts never establish amount preservation.
    - OTPs: Strict word-boundary token match required (never matches inside longer numbers).
    - Transaction IDs: Strict word-boundary token match required.
    - Includes explicit mismatch warnings without inventing or silently rewriting entities.
    """
    original_entities = extract_entities(original_text)

    if not original_entities:
        return ValidationResult(
            total_entities=0,
            preserved_count=0,
            all_preserved=True,
            entities=[],
            warnings=[],
            summary="No critical entities (URLs, phones, amounts, OTPs) detected in original message."
        )

    if not translated_text or not translated_text.strip():
        # Translation unavailable/empty: report all original entities as omitted
        omitted = [
            PreservedEntity(
                entity_type=e.entity_type,
                original_value=e.value,
                translated_value=None,
                status=EntityStatus.OMITTED,
                warning=f"{e.entity_type.value.upper()} '{e.value}' missing because translation is empty or unavailable."
            )
            for e in original_entities
        ]
        return ValidationResult(
            total_entities=len(original_entities),
            preserved_count=0,
            all_preserved=False,
            entities=omitted,
            warnings=[e.warning for e in omitted if e.warning],
            summary=f"0 of {len(original_entities)} entities preserved (translation missing)."
        )

    results: List[PreservedEntity] = []
    warnings: List[str] = []
    trans_text_lower = translated_text.lower()

    # Pre-extract entities from translated text to avoid loose substring cross-matching
    trans_amount_entities = [e for e in extract_entities(translated_text) if e.entity_type == EntityType.AMOUNT]

    for ent in original_entities:
        orig_val = ent.value
        e_type = ent.entity_type

        # 1. URL Preservation
        if e_type == EntityType.URL:
            if orig_val in translated_text:
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                ))
            elif orig_val.lower() in trans_text_lower:
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                ))
            else:
                warn = f"URL '{orig_val}' was modified or omitted in the English translation."
                warnings.append(warn)
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=None,
                    status=EntityStatus.OMITTED, warning=warn
                ))

        # 2. OTP Preservation (H-3 Fix: strict word-boundary token check; never matches inside longer numbers)
        elif e_type == EntityType.OTP:
            otp_pattern = rf'\b{re.escape(orig_val)}\b'
            if re.search(otp_pattern, translated_text):
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                ))
            else:
                warn = f"OTP verification code '{orig_val}' is missing or altered in the English translation."
                warnings.append(warn)
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=None,
                    status=EntityStatus.OMITTED, warning=warn
                ))

        # 3. Transaction ID Preservation (Strict word-boundary check)
        elif e_type == EntityType.TRANSACTION_ID:
            txn_pattern = rf'(?i)\b{re.escape(orig_val)}\b'
            if re.search(txn_pattern, translated_text):
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                ))
            else:
                warn = f"Transaction / Reference ID '{orig_val}' was omitted in the English translation."
                warnings.append(warn)
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=None,
                    status=EntityStatus.OMITTED, warning=warn
                ))

        # 4. Phone Number / Short Code Preservation (Compares isolated candidate tokens, exact match for short codes)
        elif e_type == EntityType.PHONE:
            orig_digits = _digits_only(orig_val)

            # Check exact string match
            if orig_val in translated_text:
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                ))
            elif re.search(rf'(?i)\b{re.escape(orig_val)}\b', translated_text):
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                ))
            else:
                # Extract isolated candidate phone-like tokens from translated text (5-15 digits)
                candidate_tokens = []
                for m in _INTL_PHONE_REGEX.finditer(translated_text):
                    candidate_tokens.append(m.group(0))
                for m in _LABELED_PHONE_REGEX.finditer(translated_text):
                    candidate_tokens.append(m.group(1))
                for m in _SHORT_CODE_REGEX.finditer(translated_text):
                    candidate_tokens.append(m.group(1))
                for m in re.finditer(r'\b\d{5,15}\b', translated_text):
                    candidate_tokens.append(m.group(0))

                matched = False
                for cand in candidate_tokens:
                    cand_digits = _digits_only(cand)
                    if cand_digits == orig_digits:
                        matched = True
                        break
                    elif len(orig_digits) >= 7 and (cand_digits.endswith(orig_digits) or orig_digits.endswith(cand_digits)) and abs(len(cand_digits) - len(orig_digits)) <= 3:
                        matched = True
                        break

                if matched:
                    results.append(PreservedEntity(
                        entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                    ))
                else:
                    warn = f"Phone number / short code '{orig_val}' was modified or omitted in the English translation."
                    warnings.append(warn)
                    results.append(PreservedEntity(
                        entity_type=e_type, original_value=orig_val, translated_value=None,
                        status=EntityStatus.OMITTED, warning=warn
                    ))

        # 5. Monetary Amount Preservation (Compare extracted AMOUNT entities with range & currency context)
        elif e_type == EntityType.AMOUNT:
            orig_low, orig_high, orig_curr = _normalize_amount(orig_val)

            # Check boundary-safe string match
            exact_match_regex = rf'(?i)(?<!\d){re.escape(orig_val)}(?!\d)'
            if re.search(exact_match_regex, translated_text):
                results.append(PreservedEntity(
                    entity_type=e_type, original_value=orig_val, translated_value=orig_val, status=EntityStatus.PRESERVED
                ))
            else:
                # Compare against extracted AMOUNT entities only (durations, minutes, counts are NOT amount entities)
                matched_cand = None
                if orig_low is not None:
                    for cand in trans_amount_entities:
                        cand_low, cand_high, cand_curr = _normalize_amount(cand.value)
                        if not _currencies_compatible(orig_curr, cand_curr):
                            continue

                        if orig_high is not None:
                            # Both must be ranges with matching endpoints
                            if cand_high is not None and abs(orig_low - cand_low) < 0.001 and abs(orig_high - cand_high) < 0.001:
                                matched_cand = cand.value
                                break
                        else:
                            # Both must be single amounts
                            if cand_high is None and cand_low is not None and abs(orig_low - cand_low) < 0.001:
                                matched_cand = cand.value
                                break

                if matched_cand:
                    results.append(PreservedEntity(
                        entity_type=e_type, original_value=orig_val, translated_value=matched_cand, status=EntityStatus.PRESERVED
                    ))
                else:
                    warn = f"Monetary amount '{orig_val}' was altered or omitted in the English translation."
                    warnings.append(warn)
                    results.append(PreservedEntity(
                        entity_type=e_type, original_value=orig_val, translated_value=None,
                        status=EntityStatus.MODIFIED, warning=warn
                    ))

    preserved_count = sum(1 for r in results if r.status == EntityStatus.PRESERVED)
    all_preserved = (preserved_count == len(results))
    summary = f"{preserved_count} of {len(results)} critical entities verified intact in English translation."

    return ValidationResult(
        total_entities=len(results),
        preserved_count=preserved_count,
        all_preserved=all_preserved,
        entities=results,
        warnings=warnings,
        summary=summary
    )
