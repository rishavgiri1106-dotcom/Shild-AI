"""
SHILD AI - Language Intelligence Request & Response Schemas
Module: language_intel_schemas.py

Defines strongly validated Pydantic schemas for the Language Intelligence
subsystem (Stage 2A-2). Supports language classifications, confidence ratings,
safe error descriptors, entity preservation results, and lifecycle statuses.

Design Principles:
1. Type Safety & Validation: Strict validation of message lengths and channels.
2. Non-Destructive: Original message payload is preserved without silent modification.
3. Honesty & Transparency: Supports uncertain detection and failed translation
   without inventing or fabricating synthetic results.
4. Privacy & Security: No persistence; error structures never leak stack traces or secrets.
"""

from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field, field_validator, model_validator
from entity_validator import ValidationResult

# Maximum allowed message character count (consistent with app.py MAX_MESSAGE_LENGTH)
MAX_MESSAGE_LENGTH = 10000


class SupportedChannel(str, Enum):
    """Supported communication channels consistent with Phase 1."""
    SMS = "SMS"
    WHATSAPP = "WhatsApp"
    EMAIL = "Email"
    OTHER = "Other"


class ProcessingStatus(str, Enum):
    """Lifecycle and operational status of a Language Intelligence request."""
    READY = "ready"
    PENDING_INTEGRATION = "pending_integration"
    SUCCESS = "success"
    UNSUPPORTED_LANGUAGE = "unsupported_language"
    TRANSLATION_FAILED = "translation_failed"
    UNCERTAIN_DETECTION = "uncertain_detection"
    ERROR = "error"


class DetectedLanguage(str, Enum):
    """
    Standard natural language and dialect classifications.
    Note: These classifications are probabilistic AI evaluations, not guarantees.
    """
    ENGLISH = "English"
    HINDI = "Hindi"
    SPANISH = "Spanish"
    HINGLISH = "Hinglish"
    MIXED = "Mixed language"
    UNKNOWN = "Unknown / unsupported"


class LanguageConfidence(str, Enum):
    """Confidence evaluation of the detected natural language."""
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    UNCERTAIN = "Uncertain"
    NONE = "None"


class SuspiciousPhraseExplanation(BaseModel):
    """A suspicious or high-risk phrase deconstructed in its cultural and security context."""
    original_phrase: str = Field(
        ...,
        description="The suspicious phrase extracted from the original message payload"
    )
    english_meaning: str = Field(
        ...,
        description="Faithful English translation of the phrase"
    )
    threat_explanation: str = Field(
        ...,
        description="Forensic explanation of why this phrase indicates deceptive or coercive intent"
    )


class SafeErrorInfo(BaseModel):
    """Defensive, safe error information that never leaks internal traces or credentials."""
    code: str = Field(
        ...,
        description="Machine-readable error classification code"
    )
    message: str = Field(
        ...,
        description="User-facing safe diagnostic message"
    )
    details: Optional[str] = Field(
        default=None,
        description="Sanitized contextual information without stack traces or sensitive data"
    )


class LanguageIntelRequest(BaseModel):
    """
    Request payload schema for POST /api/language-intel.
    Accepts message payload and origin channel.
    """
    message: str = Field(
        ...,
        description="Original suspicious message payload to analyze and translate."
    )
    channel: SupportedChannel = Field(
        default=SupportedChannel.OTHER,
        description="Origin communication channel ('SMS', 'WhatsApp', 'Email', 'Other')."
    )

    @model_validator(mode="before")
    @classmethod
    def resolve_channel_alias(cls, data):
        """Allow 'source' as an alias for 'channel' for maximum cross-endpoint consistency."""
        if isinstance(data, dict):
            if "channel" not in data and "source" in data:
                data["channel"] = data["source"]
        return data

    @field_validator("message")
    @classmethod
    def validate_message(cls, v: str) -> str:
        """Validate non-empty content and length constraints without modifying original text."""
        if not isinstance(v, str) or not v.strip():
            raise ValueError("Message payload cannot be empty or whitespace-only.")
        if len(v) > MAX_MESSAGE_LENGTH:
            raise ValueError(
                f"Message exceeds maximum allowed length of {MAX_MESSAGE_LENGTH} characters."
            )
        return v

    @field_validator("channel", mode="before")
    @classmethod
    def validate_channel(cls, v) -> SupportedChannel:
        """Validate channel against allowed channels, normalizing case if necessary."""
        if isinstance(v, SupportedChannel):
            return v
        if isinstance(v, str):
            clean_v = v.strip()
            # Direct match
            for member in SupportedChannel:
                if member.value.lower() == clean_v.lower():
                    return member
        raise ValueError(
            f"Invalid channel. Must be one of: {', '.join([c.value for c in SupportedChannel])}."
        )


class LanguageIntelResponse(BaseModel):
    """
    Structured response payload schema for POST /api/language-intel.
    Provides complete lifecycle status, language classification, faithful translation,
    entity preservation validation results, and safety notices.
    """
    status: ProcessingStatus = Field(
        default=ProcessingStatus.PENDING_INTEGRATION,
        description="Overall processing lifecycle status of the language operation"
    )
    channel: SupportedChannel = Field(
        default=SupportedChannel.OTHER,
        description="Communication channel context of the message"
    )
    detected_language: str = Field(
        default=DetectedLanguage.UNKNOWN.value,
        description="Primary detected natural language or dialect classification (model-driven)"
    )
    language_code: Optional[str] = Field(
        default=None,
        description="BCP-47 or ISO 639-1 language code (e.g. 'en', 'hi', 'es', 'de', 'fr', 'ar', 'pt', 'ja', 'zh', 'ru', 'hi-Latn')"
    )
    is_mixed_or_code_switched: Optional[bool] = Field(
        default=None,
        description="True when the message mixes multiple languages or scripts (code-switching)"
    )
    is_rtl: bool = Field(
        default=False,
        description="True when the original message is primarily right-to-left script (e.g. Arabic, Hebrew, Urdu)"
    )
    text_direction: str = Field(
        default="ltr",
        description="Text rendering direction for the original message ('rtl' or 'ltr')"
    )
    confidence: LanguageConfidence = Field(
        default=LanguageConfidence.NONE,
        description="Confidence level of the language classification"
    )
    is_english: Optional[bool] = Field(
        default=None,
        description="True if message is determined to be English; False if foreign or mixed"
    )
    translation_available: bool = Field(
        default=False,
        description="True if a verified English translation is available; False otherwise"
    )
    original_message: str = Field(
        ...,
        description="The original message payload, preserved exactly as submitted"
    )
    translated_text: Optional[str] = Field(
        default=None,
        description="Faithful English translation preserving critical entities, or None if unavailable"
    )
    suspicious_phrases: List[SuspiciousPhraseExplanation] = Field(
        default_factory=list,
        description="Key suspicious phrases in original language paired with English meaning and threat rationale"
    )
    entity_validation: Optional[ValidationResult] = Field(
        default=None,
        description="Detailed verification report comparing original entities against translation"
    )
    warnings: List[str] = Field(
        default_factory=list,
        description="Structured forensic or translation integrity warnings"
    )
    error: Optional[SafeErrorInfo] = Field(
        default=None,
        description="Safe error descriptor if processing halted or encountered an unrecoverable state"
    )
    disclaimer: str = Field(
        default="Language detection and translation are probabilistic AI outputs and may be imperfect. Always refer to original message evidence.",
        description="Safety and forensic reliability notice"
    )
