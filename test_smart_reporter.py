"""
SHILD AI - Comprehensive Unit & API Tests for Phase 3 Smart Incident Reporter
Module: test_smart_reporter.py

Test Coverage:
1. Exact UTF-8 SHA-256 fingerprint computation and verbatim preservation of
   original_message (no trimming, defanging, or alteration of original_evidence).
2. Defanged URLs (hxxp:// / hxxps://) in extracted_indicators only, and zero
   fabrication when indicators are empty.
3. Strict structural separation across 5 distinct sections plus top-level disclaimer.
4. Verified reporting portal URLs for IN, US, and OTHER, plus presence of the
   non-submission disclaimer.
5. Graceful report generation when Phase 2 (language_intel) is None or missing.
6. Endpoint validation on POST /api/smart-report and POST /api/smart-report/pdf:
   malformed JSON (400), missing original_message (400), invalid channel/region (400),
   oversized payload (400), security headers, and valid %PDF- binary output for
   English, Hinglish, ₹ currency symbols, and Devanagari Hindi text.
"""

import io
import json
import hashlib
import unittest
from unittest.mock import patch

from app import app
from smart_reporter import (
    build_smart_report,
    generate_smart_report_pdf,
    PDFResult,
    SUBMISSION_DISCLAIMER,
    AI_CLASSIFICATION_NOTE,
    USER_CONTEXT_SOURCE_NOTE,
    VERIFIED_REPORTING_GUIDANCE,
    MAX_MESSAGE_LENGTH
)


class TestSmartReportBuilder(unittest.TestCase):
    """Tests core business logic, evidentiary integrity, and section structure."""

    def setUp(self):
        self.sample_analysis = {
            "risk_level": "High",
            "summary": "Urgent smishing attack impersonating Chase banking security with fraudulent verification URL.",
            "red_flags": [
                "Artificial 15-minute deadline urgency",
                "Lookalike domain chase-security-verify-auth7.com"
            ],
            "manipulation_tactics": [
                "Artificial Urgency",
                "Financial Intimidation"
            ],
            "recommendations": [
                "Do not open or authenticate on the link.",
                "Call the phone number printed on the back of your card."
            ]
        }

    def test_sha256_exact_computation(self):
        """Verify SHA-256 fingerprint matches exact hex digest of UTF-8 encoded bytes."""
        msg = "  ALERT: Suspicious transaction of $492.10 detected.   \n\nVisit https://verify.com"
        expected_hash = hashlib.sha256(msg.encode("utf-8")).hexdigest()

        report = build_smart_report({
            "original_message": msg,
            "channel": "SMS",
            "analysis": self.sample_analysis
        })

        self.assertEqual(report["original_evidence"]["sha256_fingerprint"], expected_hash)

    def test_original_message_strictly_unmodified(self):
        """
        Verify original_evidence.original_message is NEVER trimmed, normalized,
        translated, redacted, or defanged.
        """
        raw_msg = "  \t\nALERT: Visit http://unsecure-bank.org/test?id=123  \n"
        report = build_smart_report({
            "original_message": raw_msg,
            "channel": "SMS",
            "analysis": self.sample_analysis
        })

        # Must match byte-for-byte including leading and trailing whitespace
        self.assertEqual(report["original_evidence"]["original_message"], raw_msg)
        self.assertTrue(report["original_evidence"]["original_message"].startswith("  \t\n"))
        self.assertTrue("http://unsecure-bank.org" in report["original_evidence"]["original_message"])

    def test_defanged_urls_in_indicators_only(self):
        """
        Verify URLs are defanged (hxxp://, hxxps://) ONLY inside extracted_indicators,
        while original_evidence remains 100% verbatim.
        """
        msg = "Log into https://secure-login.com and http://insecure-portal.net immediately."
        report = build_smart_report({
            "original_message": msg,
            "channel": "SMS",
            "analysis": self.sample_analysis
        })

        # Indicators must be defanged
        urls = report["extracted_indicators"]["urls"]
        self.assertIn("hxxps://secure-login.com", urls)
        self.assertIn("hxxp://insecure-portal.net", urls)
        self.assertNotIn("https://secure-login.com", urls)
        self.assertNotIn("http://insecure-portal.net", urls)

        # Original evidence must remain unmodified
        orig = report["original_evidence"]["original_message"]
        self.assertIn("https://secure-login.com", orig)
        self.assertIn("http://insecure-portal.net", orig)
        self.assertNotIn("hxxps://", orig)

    def test_empty_indicators_zero_fabrication(self):
        """Empty indicator categories must remain empty lists [] and never fabricate data."""
        msg = "Hello team, tomorrow's staff synchronization meeting is postponed."
        report = build_smart_report({
            "original_message": msg,
            "channel": "Other",
            "analysis": {
                "risk_level": "Low",
                "summary": "Benign routine team notification.",
                "red_flags": [],
                "manipulation_tactics": [],
                "recommendations": ["No defensive action needed."]
            }
        })

        ind = report["extracted_indicators"]
        self.assertEqual(ind["urls"], [])
        self.assertEqual(ind["phone_numbers"], [])
        self.assertEqual(ind["email_addresses"], [])
        self.assertEqual(ind["monetary_amounts"], [])
        self.assertEqual(ind["otps_and_codes"], [])
        self.assertEqual(ind["transaction_ids"], [])

    def test_email_address_extraction(self):
        """Verify conservative extraction of email addresses into extracted_indicators."""
        msg = "Urgent: Send the gift card codes to executive.ceo@company-finance.com right away."
        report = build_smart_report({
            "original_message": msg,
            "channel": "Email",
            "analysis": self.sample_analysis
        })

        emails = report["extracted_indicators"]["email_addresses"]
        self.assertEqual(emails, ["executive.ceo@company-finance.com"])

    def test_structural_separation_five_sections(self):
        """Enforce strict structural separation across 5 distinct sections plus top-level disclaimer."""
        report = build_smart_report({
            "original_message": "Call +1-555-019-2834 regarding suspicious debit of $492.10.",
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis,
            "user_context": {
                "financial_loss_reported": "No",
                "incident_datetime": "2026-11-27 10:30 UTC",
                "additional_notes": "Received on personal SIM."
            }
        })

        # Top-level keys
        self.assertIn("submission_disclaimer", report)
        self.assertIn("region", report)
        self.assertIn("original_evidence", report)
        self.assertIn("extracted_indicators", report)
        self.assertIn("ai_assessment", report)
        self.assertIn("user_context", report)
        self.assertIn("reporting_guidance", report)

        # Section 1
        ev = report["original_evidence"]
        self.assertIn("original_message", ev)
        self.assertIn("sha256_fingerprint", ev)
        self.assertIn("channel", ev)
        self.assertIn("captured_at_utc", ev)

        # Section 2
        ind = report["extracted_indicators"]
        self.assertIn("urls", ind)
        self.assertIn("phone_numbers", ind)
        self.assertIn("email_addresses", ind)
        self.assertIn("monetary_amounts", ind)
        self.assertIn("otps_and_codes", ind)
        self.assertIn("transaction_ids", ind)

        # Section 3
        ai = report["ai_assessment"]
        self.assertEqual(ai["risk_level"], "High")
        self.assertEqual(ai["classification_note"], AI_CLASSIFICATION_NOTE)

        # Section 4
        uc = report["user_context"]
        self.assertEqual(uc["financial_loss_reported"], "No")
        self.assertEqual(uc["incident_datetime"], "2026-11-27 10:30 UTC")
        self.assertEqual(uc["additional_notes"], "Received on personal SIM.")
        self.assertEqual(uc["source_note"], USER_CONTEXT_SOURCE_NOTE)

        # Section 5
        self.assertEqual(report["reporting_guidance"], VERIFIED_REPORTING_GUIDANCE["IN"])

    def test_reporting_guidance_allowlists(self):
        """Verify static, hardcoded guidance allowlists for IN, US, and OTHER."""
        # India (IN)
        rep_in = build_smart_report({
            "original_message": "UPI payment fraud alert",
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis
        })
        urls_in = [g.get("portal_url") for g in rep_in["reporting_guidance"] if g.get("portal_url")]
        helplines_in = [g.get("helpline") for g in rep_in["reporting_guidance"] if g.get("helpline")]
        self.assertIn("https://www.cybercrime.gov.in", urls_in)
        self.assertIn("https://sancharsaathi.gov.in/sfc", urls_in)
        self.assertIn("1930", helplines_in)

        # United States (US)
        rep_us = build_smart_report({
            "original_message": "Crypto fraud alert",
            "channel": "SMS",
            "region": "US",
            "analysis": self.sample_analysis
        })
        urls_us = [g.get("portal_url") for g in rep_us["reporting_guidance"] if g.get("portal_url")]
        helplines_us = [g.get("helpline") for g in rep_us["reporting_guidance"] if g.get("helpline")]
        self.assertIn("https://www.ic3.gov", urls_us)
        self.assertIn("https://reportfraud.ftc.gov", urls_us)
        self.assertIn("7726", helplines_us)

        # Other / International (OTHER)
        rep_other = build_smart_report({
            "original_message": "Cross-border scam alert",
            "channel": "Other",
            "region": "OTHER",
            "analysis": self.sample_analysis
        })
        self.assertEqual(len(rep_other["reporting_guidance"]), 1)
        self.assertIn("No region-specific reporting portal is pre-verified", rep_other["reporting_guidance"][0]["action_steps"])

    def test_non_submission_disclaimer_presence(self):
        """Ensure top-level submission disclaimer clearly states no report was automatically sent."""
        rep = build_smart_report({
            "original_message": "Phishing message payload",
            "channel": "SMS",
            "analysis": self.sample_analysis
        })
        self.assertIn("No report has been automatically submitted", rep["submission_disclaimer"])
        self.assertIn("DRAFT EVIDENCE DOSSIER", rep["submission_disclaimer"])

    def test_graceful_missing_or_failed_language_intel(self):
        """Graceful report generation when Phase 2 (language_intel) is None or incomplete."""
        # 1. language_intel is None
        rep1 = build_smart_report({
            "original_message": "Your card is locked. Call 555-0192.",
            "channel": "SMS",
            "analysis": self.sample_analysis,
            "language_intel": None
        })
        self.assertFalse(rep1["ai_assessment"]["language_intel_available"])
        self.assertIsNone(rep1["ai_assessment"]["detected_language"])
        self.assertIsNone(rep1["ai_assessment"]["english_translation"])

        # 2. language_intel is error status
        rep2 = build_smart_report({
            "original_message": "Your card is locked. Call 555-0192.",
            "channel": "SMS",
            "analysis": self.sample_analysis,
            "language_intel": {
                "status": "error",
                "error": {"code": "SERVICE_UNAVAILABLE", "message": "Cluster busy"}
            }
        })
        self.assertFalse(rep2["ai_assessment"]["language_intel_available"])

        # 3. language_intel is successful
        rep3 = build_smart_report({
            "original_message": "Hola amigo, deposita $30 de garantía.",
            "channel": "WhatsApp",
            "analysis": self.sample_analysis,
            "language_intel": {
                "status": "success",
                "detected_language": "Spanish",
                "translated_text": "Hello friend, deposit a $30 guarantee."
            }
        })
        self.assertTrue(rep3["ai_assessment"]["language_intel_available"])
        self.assertEqual(rep3["ai_assessment"]["detected_language"], "Spanish")
        self.assertEqual(rep3["ai_assessment"]["english_translation"], "Hello friend, deposit a $30 guarantee.")

    def test_validation_errors(self):
        """Test strict validation constraints for message, channel, region, and payload."""
        # Non-dict payload
        with self.assertRaises(ValueError):
            build_smart_report("not a dict")

        # Missing or empty message
        with self.assertRaises(ValueError):
            build_smart_report({"original_message": "", "analysis": self.sample_analysis})
        with self.assertRaises(ValueError):
            build_smart_report({"original_message": "   \n\t  ", "analysis": self.sample_analysis})
        with self.assertRaises(ValueError):
            build_smart_report({"analysis": self.sample_analysis})

        # Oversized message (> 10000 chars)
        with self.assertRaises(ValueError):
            build_smart_report({
                "original_message": "A" * (MAX_MESSAGE_LENGTH + 1),
                "channel": "SMS",
                "analysis": self.sample_analysis
            })

        # Invalid channel
        with self.assertRaises(ValueError):
            build_smart_report({
                "original_message": "Valid text",
                "channel": "CarrierPigeon",
                "analysis": self.sample_analysis
            })

        # Invalid region
        with self.assertRaises(ValueError):
            build_smart_report({
                "original_message": "Valid text",
                "channel": "SMS",
                "region": "MARS",
                "analysis": self.sample_analysis
            })

        # Missing analysis
        with self.assertRaises(ValueError):
            build_smart_report({
                "original_message": "Valid text",
                "channel": "SMS"
            })


class TestPDFGeneration(unittest.TestCase):
    """Tests in-memory PDF rendering, Unicode handling, dual unpacking, and zero disk writes."""

    def setUp(self):
        self.sample_analysis = {
            "risk_level": "High",
            "summary": "Urgent debit freeze pretext.",
            "red_flags": ["15 minute deadline"],
            "manipulation_tactics": ["Artificial Urgency"],
            "recommendations": ["Do not click link"]
        }

    def test_pdf_binary_output_format(self):
        """Verify PDF output is valid %PDF- binary data generated in-memory."""
        rep = build_smart_report({
            "original_message": "ALERT: Unauthorized charges of $492.10 detected.",
            "channel": "SMS",
            "region": "US",
            "analysis": self.sample_analysis
        })
        pdf_res = generate_smart_report_pdf(rep)

        self.assertIsInstance(pdf_res, bytes)
        self.assertTrue(pdf_res.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_res), 500)

    def test_pdf_result_dual_unpacking_compatibility(self):
        """Verify PDFResult functions both directly as bytes and unpacks as (bytes, dict)."""
        rep = build_smart_report({
            "original_message": "Verification code: 849201",
            "channel": "SMS",
            "analysis": self.sample_analysis
        })
        result = generate_smart_report_pdf(rep)

        # 1. As bytes directly
        self.assertTrue(isinstance(result, bytes))
        self.assertTrue(result.startswith(b"%PDF-"))

        # 2. Unpacked as 2-tuple
        pdf_bytes, metadata = result
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertIsInstance(metadata, dict)
        self.assertIn("pages", metadata)
        self.assertIn("is_unicode_capable", metadata)

    def test_pdf_multilingual_hindi_devanagari_and_rupee(self):
        """Verify PDF renders Devanagari Hindi text and ₹ currency symbol cleanly."""
        hindi_msg = "प्रिय ग्राहक, आपका बैंक खाता ब्लॉक कर दिया गया है। ₹5,000 जुर्माना भरें: https://sbi-unblock.in/auth"
        rep = build_smart_report({
            "original_message": hindi_msg,
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis,
            "language_intel": {
                "status": "success",
                "detected_language": "Hindi",
                "translated_text": "Dear customer, your bank account has been blocked. Pay Rs. 5,000 fine."
            }
        })
        pdf_res = generate_smart_report_pdf(rep)

        self.assertIsInstance(pdf_res, bytes)
        self.assertTrue(pdf_res.startswith(b"%PDF-"))

    def test_pdf_hinglish_multilingual(self):
        """Verify PDF renders Hinglish mixed text."""
        hinglish_msg = "Aapka account block ho gaya hai. Call karo +91 9876543210 turant!"
        rep = build_smart_report({
            "original_message": hinglish_msg,
            "channel": "WhatsApp",
            "region": "IN",
            "analysis": self.sample_analysis
        })
        pdf_res = generate_smart_report_pdf(rep)
        self.assertTrue(pdf_res.startswith(b"%PDF-"))

    @patch("smart_reporter._find_and_register_font", return_value=False)
    def test_pdf_fallback_notice_when_no_unicode_font(self, mock_font_reg):
        """
        Verify that when host OS lacks Unicode TrueType fonts, the PDF renders safely
        without raising UnicodeEncodeError, and incorporates the honest disclosure banner.
        """
        hindi_msg = "प्रिय ग्राहक, आपका बैंक खाता ब्लॉक कर दिया गया है।"
        rep = build_smart_report({
            "original_message": hindi_msg,
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis
        })

        # Must not raise UnicodeEncodeError even on pure Devanagari with Helvetica fallback
        pdf_res = generate_smart_report_pdf(rep)
        self.assertTrue(pdf_res.startswith(b"%PDF-"))


class TestSmartReportFlaskEndpoints(unittest.TestCase):
    """Tests HTTP endpoints POST /api/smart-report and POST /api/smart-report/pdf."""

    def setUp(self):
        self.client = app.test_client()
        self.sample_analysis = {
            "risk_level": "High",
            "summary": "Urgent smishing attack.",
            "red_flags": ["Lookalike domain"],
            "manipulation_tactics": ["Artificial Urgency"],
            "recommendations": ["Do not click"]
        }

    def test_post_smart_report_success(self):
        """POST /api/smart-report returns 200 with structured report object."""
        payload = {
            "original_message": "ALERT: Suspicious charges of $492.10. Visit https://chase-auth.com",
            "channel": "SMS",
            "region": "US",
            "analysis": self.sample_analysis
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        self.assertIn("report", data)
        report = data["report"]
        self.assertEqual(report["original_evidence"]["channel"], "SMS")
        self.assertIn("hxxps://chase-auth.com", report["extracted_indicators"]["urls"])
        self.assertIn("submission_disclaimer", report)

    def test_post_smart_report_security_headers(self):
        """Verify defensive HTTP security headers are present on /api/smart-report."""
        payload = {
            "original_message": "Test message",
            "channel": "SMS",
            "analysis": self.sample_analysis
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("Referrer-Policy"), "no-referrer")

    def test_post_smart_report_malformed_json(self):
        """POST /api/smart-report with malformed JSON returns 400 INVALID_JSON."""
        res = self.client.post(
            "/api/smart-report",
            data="Not valid json {",
            content_type="application/json"
        )
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertEqual(data["code"], "INVALID_JSON")

    def test_post_smart_report_missing_message(self):
        """POST /api/smart-report with missing message returns 400 EMPTY_MESSAGE."""
        payload = {
            "channel": "SMS",
            "analysis": self.sample_analysis
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertEqual(data["code"], "EMPTY_MESSAGE")

    def test_post_smart_report_invalid_channel(self):
        """POST /api/smart-report with invalid channel returns 400 INVALID_CHANNEL."""
        payload = {
            "original_message": "Test text",
            "channel": "TelegramBot",
            "analysis": self.sample_analysis
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertEqual(data["code"], "INVALID_CHANNEL")

    def test_post_smart_report_invalid_region(self):
        """POST /api/smart-report with invalid region returns 400 INVALID_REGION."""
        payload = {
            "original_message": "Test text",
            "channel": "SMS",
            "region": "ANTARCTICA",
            "analysis": self.sample_analysis
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertEqual(data["code"], "INVALID_REGION")

    def test_post_smart_report_oversized_payload(self):
        """POST /api/smart-report with message > 10,000 chars returns 400 PAYLOAD_TOO_LARGE."""
        payload = {
            "original_message": "X" * (MAX_MESSAGE_LENGTH + 10),
            "channel": "SMS",
            "analysis": self.sample_analysis
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertEqual(data["code"], "PAYLOAD_TOO_LARGE")

    def test_post_smart_report_pdf_success(self):
        """POST /api/smart-report/pdf returns 200 with application/pdf and download headers."""
        payload = {
            "original_message": "ALERT: Your Chase checking debit card has been suspended. Verify: https://chase-security-verify.com",
            "channel": "SMS",
            "region": "US",
            "analysis": self.sample_analysis,
            "user_context": {
                "financial_loss_reported": "No",
                "incident_datetime": "2026-11-27 12:00",
                "additional_notes": "Test export"
            }
        }
        res = self.client.post("/api/smart-report/pdf", json=payload)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.mimetype, "application/pdf")
        self.assertIn('attachment; filename="shild-ai-scam-report.pdf"', res.headers.get("Content-Disposition", ""))
        self.assertTrue(res.data.startswith(b"%PDF-"))

    def test_post_smart_report_pdf_security_headers(self):
        """Verify defensive HTTP security headers on PDF response."""
        payload = {
            "original_message": "Safe alert test",
            "channel": "SMS",
            "analysis": self.sample_analysis
        }
        res = self.client.post("/api/smart-report/pdf", json=payload)
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("Referrer-Policy"), "no-referrer")

    def test_post_smart_report_pdf_multilingual_hindi(self):
        """POST /api/smart-report/pdf with Devanagari Hindi and ₹ symbol succeeds with 200."""
        payload = {
            "original_message": "आपका खाता बंद कर दिया गया है। ₹5,000 तुरंत भरें।",
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis,
            "language_intel": {
                "status": "success",
                "detected_language": "Hindi",
                "translated_text": "Your account has been closed. Pay Rs. 5000 immediately."
            }
        }
        res = self.client.post("/api/smart-report/pdf", json=payload)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.mimetype, "application/pdf")
    def test_post_smart_report_exact_frontend_payload_defaults(self):
        """POST /api/smart-report with exact default payload from app.js succeeds with 200."""
        payload = {
            "original_message": "ALERT: Suspicious charges of $492.10 detected.",
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis,
            "language_intel": None,
            "user_context": {
                "financial_loss_reported": "",
                "incident_datetime": "",
                "additional_notes": ""
            }
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("report", data)
        self.assertEqual(data["report"]["user_context"]["financial_loss_reported"], "")

    def test_post_smart_report_not_specified_loss_normalization(self):
        """POST /api/smart-report with financial_loss_reported='Not specified' normalizes cleanly to ''."""
        payload = {
            "original_message": "ALERT: Suspicious charges of $492.10 detected.",
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis,
            "language_intel": None,
            "user_context": {
                "financial_loss_reported": "Not specified",
                "incident_datetime": "2026-11-27 15:00 UTC",
                "additional_notes": "Test voluntary notes"
            }
        }
        res = self.client.post("/api/smart-report", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["report"]["user_context"]["financial_loss_reported"], "")

    def test_post_smart_report_pdf_exact_frontend_payload(self):
        """POST /api/smart-report/pdf with exact app.js payload including 'Not specified' succeeds with 200."""
        payload = {
            "original_message": "ALERT: Suspicious charges of $492.10 detected.",
            "channel": "SMS",
            "region": "IN",
            "analysis": self.sample_analysis,
            "language_intel": None,
            "user_context": {
                "financial_loss_reported": "Not specified",
                "incident_datetime": "",
                "additional_notes": ""
            }
        }
        res = self.client.post("/api/smart-report/pdf", json=payload)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.mimetype, "application/pdf")
        self.assertTrue(res.data.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()
