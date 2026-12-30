import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from phishlens.cli import USAGE_EXIT, main
from phishlens.models import band_for


def run_cli(argv):
    stdout = io.StringIO()
    with redirect_stdout(stdout):
        exit_code = main(argv)
    return exit_code, stdout.getvalue()


class TestCli(unittest.TestCase):
    def test_url_low_exit_zero(self):
        exit_code, output = run_cli(["url", "https://www.google.com"])
        self.assertEqual(exit_code, 0)
        self.assertIn("LOW RISK", output)
        self.assertIn("0/100", output)

    def test_url_critical_exit_four(self):
        exit_code, output = run_cli(
            ["url", "http://paypal-secure-login.verify-account.xyz/login"])
        self.assertEqual(exit_code, 4)
        self.assertIn("CRITICAL RISK", output)
        self.assertIn("Evidence:", output)

    def test_url_json_is_valid_and_complete(self):
        exit_code, output = run_cli(
            ["url", "https://paypa1.com/login", "--json"])
        data = json.loads(output)
        self.assertEqual(data["kind"], "url")
        self.assertGreaterEqual(data["score"], 70)
        self.assertEqual(data["exit_code"], exit_code)
        self.assertTrue(data["evidence"])
        for item in data["evidence"]:
            self.assertIn("code", item)
            self.assertIn("points", item)
            self.assertIn("detail", item)

    def test_text_json_includes_url_breakdown(self):
        _, output = run_cli(
            ["text", "عاجل سيتم إغلاق حسابك http://paypal-secure-login.xyz/verify",
             "--json"])
        data = json.loads(output)
        self.assertEqual(data["kind"], "text")
        self.assertIn("urls", data)
        self.assertEqual(len(data["urls"]), 1)

    def test_text_human_output_has_arabic_verdict(self):
        _, output = run_cli(["text", "اجتماعنا غدا في المكتب"])
        self.assertIn("خطر منخفض", output)

    def test_shortener_exit_one_caution(self):
        exit_code, _ = run_cli(["url", "https://bit.ly/3xYzAbc"])
        self.assertEqual(exit_code, 1)

    def test_usage_error_exit_is_not_a_risk_band(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                main(["url"])  # missing argument
        self.assertEqual(caught.exception.code, USAGE_EXIT)
        self.assertEqual(USAGE_EXIT, 64)

    def test_version(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as caught:
                main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("phishlens", stdout.getvalue())


class TestBands(unittest.TestCase):
    def test_band_boundaries(self):
        self.assertEqual(band_for(0)[1], "low")
        self.assertEqual(band_for(19)[1], "low")
        self.assertEqual(band_for(20)[1], "caution")
        self.assertEqual(band_for(40)[1], "suspicious")
        self.assertEqual(band_for(70)[1], "high")
        self.assertEqual(band_for(90)[1], "critical")
        self.assertEqual(band_for(100)[1], "critical")

    def test_exit_codes_match_bands(self):
        self.assertEqual([band_for(s)[4] for s in (0, 20, 40, 70, 90)],
                         [0, 1, 2, 3, 4])


if __name__ == "__main__":
    unittest.main()
