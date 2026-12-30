import unittest

from phishlens import analyze_url
from phishlens.normalize import levenshtein, normalize_arabic, shannon_entropy, skeleton
from phishlens.url_analyzer import registrable_domain


def codes(report):
    return {item.code for item in report.evidence}


class TestLegitimateUrls(unittest.TestCase):
    def test_official_google_is_low(self):
        report = analyze_url("https://www.google.com")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.verdict, "low")

    def test_official_login_page_not_flagged_for_keywords(self):
        report = analyze_url("https://accounts.google.com/signin")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.details["official_brand_domain"], "google")

    def test_official_paypal_login_is_low(self):
        self.assertLess(analyze_url("https://www.paypal.com/login").score, 20)

    def test_official_microsoft_sso_is_low(self):
        url = "https://login.microsoftonline.com/common/oauth2/authorize"
        self.assertLess(analyze_url(url).score, 20)

    def test_plain_site_is_low(self):
        self.assertEqual(analyze_url("https://example.com/about").score, 0)

    def test_news_site_is_low(self):
        self.assertLess(analyze_url("https://www.bbc.com/news/world").score, 20)

    def test_github_pages_root_not_brand_impersonation(self):
        report = analyze_url("https://github.io/myproject")
        self.assertNotIn("brand_impersonation", codes(report))
        self.assertLess(report.score, 20)

    def test_user_github_pages_only_free_hosting_note(self):
        report = analyze_url("https://someuser.github.io/blog")
        self.assertIn("free_hosting", codes(report))
        self.assertLess(report.score, 20)

    def test_legit_punycode_city_is_low(self):
        # xn--mnchen-3ya.de is münchen.de
        report = analyze_url("https://xn--mnchen-3ya.de/")
        self.assertIn("punycode", codes(report))
        self.assertLess(report.score, 20)


class TestBrandImpersonation(unittest.TestCase):
    def test_digit_swap_lookalike_is_high(self):
        report = analyze_url("https://paypa1.com/login")
        self.assertIn("brand_impersonation", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_brand_on_wrong_tld(self):
        report = analyze_url("https://paypal.xyz/")
        self.assertIn("brand_impersonation", codes(report))
        self.assertIn("suspicious_tld", codes(report))
        self.assertGreaterEqual(report.score, 40)

    def test_brand_embedded_with_action_words(self):
        report = analyze_url("http://paypal-secure-login.example.com/verify")
        self.assertIn("brand_impersonation", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_brand_in_subdomain_of_stranger(self):
        report = analyze_url("https://paypal.com.evil-example.com/login")
        self.assertIn("brand_impersonation", codes(report))
        self.assertEqual(report.details["registrable_domain"], "evil-example.com")
        self.assertGreaterEqual(report.score, 70)

    def test_brand_subdomain_on_free_hosting(self):
        report = analyze_url("https://paypal.github.io/login")
        self.assertIn("brand_impersonation", codes(report))
        self.assertIn("free_hosting", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_typosquat_distance_one(self):
        report = analyze_url("https://paypl.com/login")
        self.assertIn("brand_impersonation", codes(report))
        self.assertGreaterEqual(report.score, 40)

    def test_rn_for_m_lookalike(self):
        report = analyze_url("https://rnicrosoft.com/login")
        self.assertIn("brand_impersonation", codes(report))

    def test_homograph_punycode_is_critical(self):
        # xn--pypal-4ve.com decodes to pаypal.com with a Cyrillic а.
        report = analyze_url("https://xn--pypal-4ve.com/login")
        self.assertIn("punycode", codes(report))
        self.assertIn("mixed_scripts", codes(report))
        self.assertIn("homograph_chars", codes(report))
        self.assertIn("brand_impersonation", codes(report))
        self.assertGreaterEqual(report.score, 90)

    def test_raw_unicode_homograph(self):
        report = analyze_url("https://pаypal.com/login")  # Cyrillic а
        self.assertIn("unicode_host", codes(report))
        self.assertIn("mixed_scripts", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_generic_word_brand_is_weaker(self):
        report = analyze_url("https://apple-pie-recipes.com/")
        self.assertLess(report.score, 40)


class TestHostTricks(unittest.TestCase):
    def test_at_trick(self):
        report = analyze_url("https://paypal.com@evil-example.com/login")
        self.assertIn("at_trick", codes(report))
        self.assertEqual(report.details["host"], "evil-example.com")
        self.assertGreaterEqual(report.score, 40)

    def test_ip_host_login(self):
        report = analyze_url("http://185.220.10.4/login/verify")
        self.assertIn("ip_host", codes(report))
        self.assertIn("plain_http", codes(report))
        self.assertNotIn("excessive_subdomains", codes(report))
        self.assertGreaterEqual(report.score, 40)

    def test_encoded_ip_host(self):
        report = analyze_url("http://2130706433/login")
        self.assertIn("ip_host", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_ipv6_host(self):
        report = analyze_url("http://[2001:db8::1]/login")
        self.assertIn("ip_host", codes(report))

    def test_shortener_alone_is_caution(self):
        report = analyze_url("https://bit.ly/3xYzAbc")
        self.assertIn("url_shortener", codes(report))
        self.assertEqual(report.verdict, "caution")

    def test_excessive_subdomains(self):
        report = analyze_url("https://a.b.c.d.evil-example.com/")
        self.assertIn("excessive_subdomains", codes(report))

    def test_suspicious_tld(self):
        report = analyze_url("https://g00gle-verify.top/account")
        self.assertIn("suspicious_tld", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_nonstandard_port(self):
        report = analyze_url("https://example.com:8443/login")
        self.assertIn("nonstandard_port", codes(report))

    def test_dangerous_scheme(self):
        report = analyze_url("javascript:alert(document.cookie)")
        self.assertIn("dangerous_scheme", codes(report))
        self.assertGreaterEqual(report.score, 70)

    def test_data_scheme(self):
        report = analyze_url("data:text/html;base64,PHNjcmlwdD4=")
        self.assertIn("dangerous_scheme", codes(report))

    def test_apk_download(self):
        report = analyze_url("https://example.com/download/update.apk")
        self.assertIn("executable_download", codes(report))

    def test_redirect_parameter(self):
        report = analyze_url("https://example.com/out?redirect=https://evil.example/login")
        self.assertIn("open_redirect_param", codes(report))

    def test_double_encoding(self):
        report = analyze_url("https://example.com/%252e%252e/login")
        self.assertIn("double_encoding", codes(report))

    def test_credential_keywords_stack(self):
        report = analyze_url(
            "https://secure-login-verify-account-update.example.com/password")
        self.assertIn("credential_keywords", codes(report))
        self.assertGreaterEqual(report.score, 20)

    def test_bare_domain_without_scheme(self):
        report = analyze_url("paypal-secure-login.xyz/verify")
        self.assertGreaterEqual(report.score, 70)

    def test_empty_url_does_not_crash(self):
        report = analyze_url("")
        self.assertGreater(report.score, 0)

    def test_score_is_capped_at_100(self):
        report = analyze_url(
            "http://paypal-secure-login.verify-account.xyz/login?cmd=confirm&otp=1")
        self.assertLessEqual(report.score, 100)
        self.assertEqual(report.verdict, "critical")


class TestHelpers(unittest.TestCase):
    def test_registrable_domain_simple(self):
        self.assertEqual(registrable_domain("accounts.google.com"), "google.com")

    def test_registrable_domain_second_level_suffix(self):
        self.assertEqual(registrable_domain("www.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(registrable_domain("login.example.com.sa"), "example.com.sa")

    def test_skeleton_flattens_lookalikes(self):
        self.assertEqual(skeleton("paypa1"), "paypal")
        self.assertEqual(skeleton("rnicrosoft"), "microsoft")
        self.assertEqual(skeleton("pаypal"), "paypal")  # Cyrillic а

    def test_levenshtein(self):
        self.assertEqual(levenshtein("paypal", "paypal"), 0)
        self.assertEqual(levenshtein("paypl", "paypal"), 1)
        self.assertEqual(levenshtein("gogle", "google"), 1)

    def test_entropy_random_beats_word(self):
        self.assertGreater(shannon_entropy("x9kq2mz7pv4w"), shannon_entropy("banana"))

    def test_arabic_normalization(self):
        self.assertEqual(normalize_arabic("إغلاق"), "اغلاق")
        self.assertEqual(normalize_arabic("٢٤ ساعة"), "24 ساعه")
        self.assertEqual(normalize_arabic("حسابك"), "حسابك")


if __name__ == "__main__":
    unittest.main()
