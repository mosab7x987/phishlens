import unittest

from phishlens import analyze_text, extract_urls


def codes(report):
    return {item.code for item in report.evidence}


class TestArabicPhishing(unittest.TestCase):
    def test_full_arabic_phish_is_critical(self):
        message = (
            "عاجل: سيتم إغلاق حسابك خلال 24 ساعة. تحقق من حسابك فوراً "
            "من خلال الرابط http://paypal-secure-login.xyz/verify "
            "وأدخل كلمة المرور"
        )
        report = analyze_text(message)
        self.assertIn("urgency", codes(report))
        self.assertIn("account_threat", codes(report))
        self.assertIn("credential_request", codes(report))
        self.assertIn("embedded_url_risk", codes(report))
        self.assertGreaterEqual(report.score, 90)
        self.assertTrue(report.details["arabic_text"])

    def test_arabic_otp_request(self):
        report = analyze_text("أرسل لنا رمز التحقق الذي وصلك لإتمام العملية")
        self.assertIn("otp_request", codes(report))
        self.assertGreaterEqual(report.score, 20)

    def test_levantine_dialect_otp_request(self):
        report = analyze_text("ابعتلنا الكود اللي وصلك بسرعة قبل ما يتسكر حسابك")
        self.assertIn("otp_request", codes(report))
        self.assertIn("urgency", codes(report))

    def test_arabic_prize_and_fee(self):
        report = analyze_text(
            "مبروك! لقد ربحت جائزة نقدية، ادفع رسوم الاستلام واستلم جائزتك الآن")
        self.assertIn("prize_lure", codes(report))
        self.assertIn("payment_request", codes(report))
        self.assertIn("combo_prize_fee", codes(report))
        self.assertGreaterEqual(report.score, 40)

    def test_arabic_without_hamza_still_matches(self):
        # Sloppy spelling: no hamzas, ة written ه.
        report = analyze_text("عاجل سيتم اغلاق حسابك خلال 24 ساعه ادخل كلمه المرور")
        self.assertIn("account_threat", codes(report))
        self.assertIn("credential_request", codes(report))

    def test_arabic_indic_digits_deadline(self):
        report = analyze_text("تنبيه أخير: حسابك مهدد، تصرف خلال ٢٤ ساعة")
        self.assertIn("urgency", codes(report))

    def test_delivery_lure_arabic(self):
        report = analyze_text("طردك محتجز، ادفع رسوم الاستلام من الرابط")
        self.assertIn("delivery_lure", codes(report))


class TestEnglishPhishing(unittest.TestCase):
    def test_suspended_account_with_shortener(self):
        message = ("Dear customer, your account has been suspended. "
                   "Verify your account immediately: https://bit.ly/xyz123")
        report = analyze_text(message)
        self.assertIn("account_threat", codes(report))
        self.assertIn("verify_identity", codes(report))
        self.assertIn("impersonation_greeting", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_otp_share_request(self):
        report = analyze_text("Please send us the verification code we just sent you")
        self.assertIn("otp_request", codes(report))

    def test_seed_phrase_request(self):
        report = analyze_text("Enter your seed phrase to restore your wallet")
        self.assertIn("credential_request", codes(report))

    def test_parcel_fee_lure(self):
        message = ("URGENT!!! Act now!!! Your parcel is held, pay a fee to "
                   "release it: http://dhl-delivery-fee.top/pay")
        report = analyze_text(message)
        self.assertIn("delivery_lure", codes(report))
        self.assertIn("payment_request", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_guaranteed_profit(self):
        report = analyze_text("Guaranteed profit! Double your money in a week")
        self.assertIn("money_lure", codes(report))


class TestLegitimateMessages(unittest.TestCase):
    def test_real_arabic_otp_warning_is_low(self):
        message = ("رمز التحقق الخاص بك هو 482913. لا تشاركه مع أحد، "
                   "لن نطلب منك هذا الرمز أبداً.")
        report = analyze_text(message)
        self.assertNotIn("otp_request", codes(report))
        self.assertLess(report.score, 20)

    def test_real_english_otp_warning_is_low(self):
        report = analyze_text(
            "Your verification code is 123456. Do not share it with anyone.")
        self.assertNotIn("otp_request", codes(report))
        self.assertLess(report.score, 20)

    def test_ordinary_arabic_message_is_low(self):
        report = analyze_text(
            "اجتماعنا غداً الساعة العاشرة صباحاً في المكتب، لا تنسى إحضار التقرير.")
        self.assertEqual(report.score, 0)

    def test_ordinary_english_message_with_official_link_is_low(self):
        report = analyze_text(
            "Hi Sara, the report is ready at https://docs.google.com/document/d/abc")
        self.assertLess(report.score, 20)

    def test_empty_message(self):
        self.assertEqual(analyze_text("").score, 0)


class TestUrlExtraction(unittest.TestCase):
    def test_extracts_https_and_bare_domains(self):
        urls = extract_urls("go to https://example.com/a and bit.ly/xyz now")
        self.assertIn("https://example.com/a", urls)
        self.assertIn("bit.ly/xyz", urls)

    def test_extraction_deduplicates(self):
        urls = extract_urls("https://example.com https://example.com")
        self.assertEqual(urls, ["https://example.com"])

    def test_no_urls_in_plain_text(self):
        self.assertEqual(extract_urls("hello world, see you at 5"), [])

    def test_embedded_url_breakdown_present(self):
        report = analyze_text("check http://paypal-secure-login.xyz/verify please")
        self.assertEqual(len(report.urls), 1)
        self.assertGreaterEqual(report.urls[0].score, 70)


if __name__ == "__main__":
    unittest.main()
