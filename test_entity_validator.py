"""
SHILD AI - Unit Tests for Entity Extraction & Validation Utility
Module: test_entity_validator.py

Tests conservative entity extraction, preservation checking, mismatch reporting,
and false positive resistance across English, Hindi, and Spanish.
"""

import unittest
from entity_validator import (
    extract_entities,
    validate_preserved_entities,
    EntityType,
    EntityStatus,
    ValidationResult
)


class TestEntityExtraction(unittest.TestCase):
    """Tests conservative extraction of URLs, OTPs, phones, amounts, and txn IDs."""

    # 1. URL Extraction Tests
    def test_url_extraction_standard(self):
        text = "Visit https://chase-security-verify.com/id/98213 to confirm your identity."
        entities = extract_entities(text)
        urls = [e for e in entities if e.entity_type == EntityType.URL]
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0].value, "https://chase-security-verify.com/id/98213")

    def test_url_extraction_trailing_punctuation(self):
        text = "Check your account at https://bank-login.com/auth."
        entities = extract_entities(text)
        urls = [e for e in entities if e.entity_type == EntityType.URL]
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0].value, "https://bank-login.com/auth")
        self.assertFalse(urls[0].value.endswith("."))

    def test_url_extraction_www_prefix(self):
        text = "Go to www.chase-secure-portal.net/login immediately."
        entities = extract_entities(text)
        urls = [e for e in entities if e.entity_type == EntityType.URL]
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0].value, "www.chase-secure-portal.net/login")

    # 2. Monetary Amount Extraction Tests
    def test_monetary_extraction_english(self):
        text = "Unauthorized charges of $492.10 detected. Send $500 right now."
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertIn("$492.10", amounts)
        self.assertIn("$500", amounts)

    def test_monetary_extraction_spanish_and_usdt(self):
        text = "Pagamos $250-$600 diarios en USDT. Deposita $30 de garantía con la tesorera."
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        # Should detect $250-$600 (or $250 and $600) and $30
        self.assertTrue(any("$30" in a for a in amounts))
        self.assertTrue(any("250" in a for a in amounts))

    def test_monetary_extraction_hindi(self):
        text = "आपके खाते से ₹5,000 की कटौती हुई है। कृपया Rs. 500 का शुल्क अदा करें।"
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertTrue(any("₹5,000" in a or "5,000" in a for a in amounts))
        self.assertTrue(any("500" in a for a in amounts))

    def test_monetary_extraction_hindi_words(self):
        text = "कुल बकाया 1200 रुपये तुरंत जमा करें।"
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertTrue(any("1200" in a for a in amounts))

    # 3. OTP-like Code Extraction Tests
    def test_otp_extraction_english(self):
        text = "Your one-time security OTP is 982134. Do not share this code."
        entities = extract_entities(text)
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        self.assertEqual(len(otps), 1)
        self.assertEqual(otps[0].value, "982134")

    def test_otp_extraction_english_suffix(self):
        text = "849201 is your verification code for online banking."
        entities = extract_entities(text)
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        self.assertEqual(len(otps), 1)
        self.assertEqual(otps[0].value, "849201")

    def test_otp_extraction_spanish(self):
        text = "Su código de seguridad es 481902 para validar su transferencia."
        entities = extract_entities(text)
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        self.assertEqual(len(otps), 1)
        self.assertEqual(otps[0].value, "481902")

    def test_otp_extraction_hindi(self):
        text = "आपका ओटीपी 739104 है, इसे किसी के साथ साझा न करें।"
        entities = extract_entities(text)
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        self.assertEqual(len(otps), 1)
        self.assertEqual(otps[0].value, "739104")

    def test_otp_extraction_hinglish(self):
        text = "Use OTP 59281 to verify your account."
        entities = extract_entities(text)
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        self.assertEqual(len(otps), 1)
        self.assertEqual(otps[0].value, "59281")

    # 4. Phone Number Extraction Tests
    def test_phone_extraction_us_and_intl(self):
        text = "Call +1 (555) 019-2834 or mobile 555-019-2834 immediately."
        entities = extract_entities(text)
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        self.assertTrue(len(phones) >= 1)
        self.assertTrue(any("555" in p.value for p in phones))

    def test_phone_extraction_indian_mobile(self):
        text = "बिजली विभाग अधिकारी से 9876543210 पर तुरंत संपर्क करें।"
        entities = extract_entities(text)
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        self.assertEqual(len(phones), 1)
        self.assertEqual(phones[0].value, "9876543210")

    def test_phone_extraction_spanish(self):
        text = "Contactar al teléfono +34 912 345 678 para más información."
        entities = extract_entities(text)
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        self.assertTrue(len(phones) >= 1)
        self.assertTrue(any("912" in p.value for p in phones))

    # 5. Transaction ID Extraction Tests
    def test_transaction_id_extraction(self):
        text = "Your transaction Ref: TXN-894210 is on hold. UTR: 74920148."
        entities = extract_entities(text)
        txns = [e.value for e in entities if e.entity_type == EntityType.TRANSACTION_ID]
        self.assertTrue("TXN-894210" in txns or any("894210" in t for t in txns))
        self.assertTrue("74920148" in txns or any("74920148" in t for t in txns))

    # 6. False Positive Resistance Tests
    def test_false_positive_plain_years_and_versions(self):
        text = "In 2026, SHILD AI deployed version 3.9.6 for security analysis."
        entities = extract_entities(text)
        # Plain year 2026 should NOT be flagged as OTP or amount or phone
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        amounts = [e for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertEqual(len(otps), 0)
        self.assertEqual(len(amounts), 0)

    def test_false_positive_plain_numbers_and_minutes(self):
        text = "Verify your account within 15 minutes to avoid permanent closure."
        entities = extract_entities(text)
        # "15" is just a duration, not money, phone, or OTP
        self.assertEqual(len(entities), 0)

    def test_false_positive_abbreviations(self):
        text = "Please respond before 5 p.m. e.g. send confirmation via text."
        entities = extract_entities(text)
        urls = [e for e in entities if e.entity_type == EntityType.URL]
        # "p.m." and "e.g." must NOT be extracted as URLs
        self.assertEqual(len(urls), 0)


class TestEntityPreservationValidation(unittest.TestCase):
    """Tests comparison between original and translated messages."""

    def test_all_entities_preserved(self):
        orig = "ALERT: Unauthorized charges of $492.10. Verify: https://chase-security.com/id/98213"
        trans = "ALERT: Unauthorized charges of $492.10. Verify: https://chase-security.com/id/98213"
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 2)
        self.assertEqual(len(result.warnings), 0)

    def test_url_omitted_in_translation(self):
        orig = "Click here: https://fake-bank-auth.com/login"
        trans = "Click here to login to your bank"  # Model omitted the phishing link
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertEqual(result.preserved_count, 0)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("https://fake-bank-auth.com/login", result.warnings[0])
        self.assertEqual(result.entities[0].status, EntityStatus.OMITTED)

    def test_otp_dropped_in_translation(self):
        orig = "Your security OTP is 482190 for authorization."
        trans = "Your security one-time password has been sent for authorization."
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertTrue(any("482190" in w for w in result.warnings))

    def test_monetary_amount_altered_in_translation(self):
        orig = "Total deposit required is $30."
        trans = "Total deposit required is 500 dollars."  # Altered number
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertTrue(any("$30" in w for w in result.warnings))

    def test_phone_number_formatting_flexibility(self):
        orig = "Call us at +1 (555) 019-2834."
        trans = "Call us at +1-555-019-2834."  # Different punctuation, same digits
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 1)

    def test_hindi_electricity_scam_preservation(self):
        orig = "प्रिय ग्राहक, बिजली बिल के लिए 9876543210 पर संपर्क करें या http://bijli-update.in पर जाएं।"
        trans = "Dear customer, contact 9876543210 for your electricity bill or visit http://bijli-update.in."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 2)
        self.assertEqual(len(result.warnings), 0)

    def test_spanish_whatsapp_task_preservation(self):
        orig = "Pagamos $250-$600 diarios en USDT. Deposita $30 de garantía."
        trans = "We pay $250-$600 daily in USDT. Deposit $30 security guarantee."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(len(result.warnings), 0)

    def test_empty_translation_flags_omission(self):
        orig = "Your code is 123456 at https://site.com"
        result = validate_preserved_entities(orig, None)
        self.assertFalse(result.all_preserved)
        self.assertEqual(result.preserved_count, 0)
        self.assertEqual(len(result.warnings), result.total_entities)

    def test_read_only_integrity_original_not_modified(self):
        orig = "Important alert: visit https://secure.com immediately."
        orig_copy = orig
        _ = validate_preserved_entities(orig, "visit https://secure.com")
        self.assertEqual(orig, orig_copy)

    def test_url_with_query_params_and_anchor(self):
        orig = "Verify your account at https://bank-login.com/auth?token=abc1234&lang=en#confirm"
        trans = "Verify your account at https://bank-login.com/auth?token=abc1234&lang=en#confirm"
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 1)

    def test_false_positive_dates(self):
        text = "Your appointment is scheduled on 2026-11-19 and 19/11/2026."
        entities = extract_entities(text)
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        self.assertEqual(len(phones), 0)
        self.assertEqual(len(otps), 0)

    def test_false_positive_percentages_and_decimals(self):
        text = "You received a 25% discount. The average rating was 4.8 out of 5 stars."
        entities = extract_entities(text)
        amounts = [e for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertEqual(len(amounts), 0)

    def test_complex_multi_entity_payload(self):
        orig = (
            "ALERT: Your card charged $1,250.00 USD. Ref: TXN-894210. "
            "Use OTP 982134 at https://secure-bank.com/id/123 or call +1 (555) 019-2834."
        )
        trans = (
            "ALERT: Your card charged $1,250.00 USD. Ref: TXN-894210. "
            "Use OTP 982134 at https://secure-bank.com/id/123 or call +1 (555) 019-2834."
        )
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.total_entities, 5)  # Amount, TxnID, OTP, URL, Phone
        self.assertEqual(result.preserved_count, 5)
        self.assertEqual(len(result.warnings), 0)

    def test_empty_and_whitespace_inputs(self):
        result1 = validate_preserved_entities("", "")
        self.assertTrue(result1.all_preserved)
        self.assertEqual(result1.total_entities, 0)

        result2 = validate_preserved_entities("   ", "   ")
        self.assertTrue(result2.all_preserved)
        self.assertEqual(result2.total_entities, 0)


class TestRegressionBugFixes(unittest.TestCase):
    """
    Dedicated regression test suite verifying fixes for:
    - H-1: Monetary Amount False Preservation (duration/unrelated count collision)
    - H-2: Phone Number False Preservation (concatenated digit stream fusion)
    - H-3: OTP Substring False Preservation (word boundary enforcement)
    - M-1: Spanish European Amount Formats (comma decimal, period thousands)
    - M-2: Compound OTP Phrases (OTP code, verification PIN, etc.)
    """

    # H-1 Regression: Monetary Amount False Preservation
    def test_regression_h1_duration_collision_fails_preservation(self):
        """$30 vs '500 dollars within 30 minutes' must NOT be marked preserved."""
        orig = "Total deposit required is $30."
        trans = "Deposit 500 dollars within 30 minutes."
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertEqual(result.preserved_count, 0)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("$30", result.warnings[0])
        self.assertEqual(result.entities[0].status, EntityStatus.MODIFIED)

    def test_regression_h1_valid_currency_normalization(self):
        """$30 vs '30 USD' or '$30.00' must be marked preserved."""
        orig = "Total deposit required is $30."
        trans = "Total deposit required is 30 USD."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 1)

    # H-2 Regression: Phone Number False Preservation
    def test_regression_h2_digit_concatenation_fails_preservation(self):
        """'555-0192' vs '5550 items and 1928 orders' must NOT fuse into 5550192."""
        orig = "Contact us at 555-0192 now."
        trans = "Your balance has 5550 items and 1928 orders."
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertEqual(result.preserved_count, 0)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("555-0192", result.warnings[0])
        self.assertEqual(result.entities[0].status, EntityStatus.OMITTED)

    def test_regression_h2_isolated_phone_candidate_preserves(self):
        """'555-0192' vs 'Call 555-0192 immediately' must preserve correctly."""
        orig = "Contact us at 555-0192 now."
        trans = "Call 555-0192 immediately."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 1)

    # H-3 Regression: OTP Substring False Preservation
    def test_regression_h3_otp_embedded_inside_longer_number_fails(self):
        """OTP '1234' vs 'tracking number 98123476' must NOT match without word boundary."""
        orig = "Your one-time security OTP is 1234."
        trans = "Your tracking number is 98123476."
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertEqual(result.preserved_count, 0)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("1234", result.warnings[0])
        self.assertEqual(result.entities[0].status, EntityStatus.OMITTED)

    def test_regression_h3_otp_word_boundary_preserves(self):
        """OTP '1234' vs 'Use OTP 1234 to verify' must preserve correctly."""
        orig = "Your one-time security OTP is 1234."
        trans = "Use OTP 1234 to verify."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 1)

    # M-1 Regression: Spanish European Amount Formats
    def test_regression_m1_spanish_european_amount_extraction(self):
        """Must correctly extract European comma decimal and period thousands amounts."""
        text = "El cargo no autorizado es de 492,10 € y el saldo total es 1.250,50 EUR."
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertTrue(any("492,10" in a for a in amounts))
        self.assertTrue(any("1.250,50" in a for a in amounts))

    def test_regression_m1_spanish_european_amount_preservation(self):
        """492,10 € vs '492.10 EUR' must match as equivalent monetary amounts."""
        orig = "El cargo fue de 492,10 €."
        trans = "The charge was 492.10 EUR."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 1)

    # M-2 Regression: Compound OTP Phrases
    def test_regression_m2_compound_otp_phrases(self):
        """Must extract OTP from compound phrasing in English, Spanish, and Hindi."""
        cases = [
            ("Your OTP code is 123456.", "123456"),
            ("Your verification code is 123456.", "123456"),
            ("Su código de seguridad es 123456.", "123456"),
            ("आपका ओटीपी कोड 123456 है।", "123456"),
        ]
        for text, expected in cases:
            entities = extract_entities(text)
            otps = [e for e in entities if e.entity_type == EntityType.OTP]
            self.assertEqual(len(otps), 1, f"Failed to extract OTP from '{text}'")
            self.assertEqual(otps[0].value, expected, f"Expected {expected} from '{text}', got {otps[0].value}")

    # Phase 2 Refinement Tests: Suffix Currency Ranges
    def test_suffix_currency_range_extraction_hyphen(self):
        """Must extract 250-600 USDT as a single range entity."""
        text = "Pagamos 250-600 USDT diarios por realizar tareas sencillas."
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertTrue(any("250-600 USDT" in a or "250-600" in a for a in amounts), f"Got amounts: {amounts}")

    def test_suffix_currency_range_extraction_en_dash(self):
        """Must extract 250 – 600 USDT with en-dash."""
        text = "Gana entre 250 – 600 USDT al día."
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertTrue(len(amounts) >= 1)
        self.assertTrue(any("250" in a and "600" in a for a in amounts))

    def test_suffix_currency_range_extraction_to_keyword(self):
        """Must extract '50 to 100 EUR' as a valid range."""
        text = "Deposit 50 to 100 EUR to unlock access."
        entities = extract_entities(text)
        amounts = [e.value for e in entities if e.entity_type == EntityType.AMOUNT]
        self.assertTrue(any("50 to 100 EUR" in a for a in amounts))

    def test_suffix_currency_range_preservation_equivalent(self):
        """$250-$600 diarios en USDT vs '250-600 USDT daily' must be preserved."""
        orig = "Pagamos $250-$600 diarios en USDT. Deposita $30 de garantía."
        trans = "We pay 250-600 USDT daily. Deposit $30 guarantee."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved, f"Failed preservation: {result.warnings}")
        self.assertEqual(result.preserved_count, len(result.entities))

    def test_suffix_currency_range_preservation_spaced_and_to(self):
        """'100 - 500 USD' vs '100 to 500 USD' must be preserved."""
        orig = "Earn 100 - 500 USD per task."
        trans = "Earn 100 to 500 USD per task."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved, f"Failed preservation: {result.warnings}")

    def test_suffix_currency_range_mismatch_changed_endpoint(self):
        """Changed range (250-600 USDT vs 250-800 USDT) must trigger mismatch."""
        orig = "Pagamos 250-600 USDT diarios."
        trans = "We pay 250-800 USDT daily."
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertTrue(any(e.status == EntityStatus.MODIFIED for e in result.entities))

    def test_suffix_currency_range_mismatch_missing_endpoint(self):
        """Missing endpoint (250-600 USDT vs 600 USDT) must trigger mismatch."""
        orig = "Pagamos 250-600 USDT diarios."
        trans = "We pay 600 USDT daily."
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)
        self.assertTrue(any(e.status == EntityStatus.MODIFIED for e in result.entities))

    # Phase 2 Refinement Tests: SMS Sender Short Codes
    def test_short_code_extraction_from_sender(self):
        """Must extract 5-6 digit SMS short codes with context."""
        text = "From: 55201. Your account has been temporarily restricted."
        entities = extract_entities(text)
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        self.assertEqual(len(phones), 1)
        self.assertEqual(phones[0].value, "55201")

    def test_short_code_extraction_reply_stop(self):
        """Must extract short code from 'Text STOP to 84848'."""
        text = "Fraud alert from Chase. Reply YES to confirm or text STOP to 84848."
        entities = extract_entities(text)
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        self.assertTrue(any(p.value == "84848" for p in phones))

    def test_short_code_preservation_intact(self):
        """Preserves short code when intact in translation."""
        orig = "From: 55201. Your account is suspended."
        trans = "From: 55201. Your account is suspended."
        result = validate_preserved_entities(orig, trans)
        self.assertTrue(result.all_preserved)
        self.assertEqual(result.preserved_count, 1)

    def test_short_code_preservation_altered(self):
        """Flags mismatch when short code is altered in translation."""
        orig = "From: 55201. Your account is suspended."
        trans = "From: 99999. Your account is suspended."
        result = validate_preserved_entities(orig, trans)
        self.assertFalse(result.all_preserved)

    def test_short_code_does_not_extract_arbitrary_numbers(self):
        """Ordinary 5-digit numbers without sender keywords must NOT be extracted as short codes."""
        text = "In 2026, over 55201 users joined our community."
        entities = extract_entities(text)
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        self.assertEqual(len(phones), 0)

    def test_short_code_does_not_conflict_with_otp(self):
        """OTP code with OTP keyword must remain OTP, not short code."""
        text = "Your OTP code is 84848. Do not share."
        entities = extract_entities(text)
        otps = [e for e in entities if e.entity_type == EntityType.OTP]
        phones = [e for e in entities if e.entity_type == EntityType.PHONE]
        self.assertEqual(len(otps), 1)
        self.assertEqual(otps[0].value, "84848")
        self.assertEqual(len(phones), 0)


if __name__ == "__main__":
    unittest.main()
