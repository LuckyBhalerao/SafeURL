"""
Unit Tests for URL Feature Extraction Pipeline
"""

import unittest
import sys
from pathlib import Path

# Add backend directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from feature_extractor import (
    FEATURE_NAMES,
    calculate_shannon_entropy,
    extract_feature_dict,
    extract_feature_vector
)


class TestFeatureExtractor(unittest.TestCase):
    def test_feature_names_count(self):
        """Verify feature names list contains exactly 30 features."""
        self.assertEqual(len(FEATURE_NAMES), 30)

    def test_empty_and_none_url(self):
        """Verify empty and None inputs return zeroed feature vector without raising exceptions."""
        for empty_val in ["", None, "   "]:
            vec = extract_feature_vector(empty_val)
            self.assertEqual(len(vec), 30)
            self.assertTrue(all(v == 0.0 for v in vec))

    def test_vector_matches_dict_order(self):
        """Verify extract_feature_vector matches extract_feature_dict order."""
        test_url = "https://example.com/test?query=1"
        feat_dict = extract_feature_dict(test_url)
        feat_vec = extract_feature_vector(test_url)

        self.assertEqual(len(feat_vec), len(FEATURE_NAMES))
        for i, name in enumerate(FEATURE_NAMES):
            self.assertEqual(feat_vec[i], feat_dict[name])

    def test_https_detection(self):
        """Verify scheme detection for HTTPS and HTTP."""
        https_dict = extract_feature_dict("https://secure.example.com")
        http_dict = extract_feature_dict("http://insecure.example.com")

        self.assertEqual(https_dict["is_https"], 1.0)
        self.assertEqual(http_dict["is_https"], 0.0)

    def test_ip_address_detection(self):
        """Verify detection of raw IP address hostnames."""
        ip_url = "http://192.168.1.1:8080/login"
        non_ip_url = "https://example.com/login"

        self.assertEqual(extract_feature_dict(ip_url)["has_ip"], 1.0)
        self.assertEqual(extract_feature_dict(non_ip_url)["has_ip"], 0.0)

    def test_suspicious_tld_detection(self):
        """Verify suspicious TLDs are correctly flagged."""
        suspicious_url = "http://phishing-site.xyz/verify"
        standard_url = "https://example.org/about"

        self.assertEqual(extract_feature_dict(suspicious_url)["suspicious_tld"], 1.0)
        self.assertEqual(extract_feature_dict(standard_url)["suspicious_tld"], 0.0)

    def test_shortening_service_detection(self):
        """Verify URL shortening services are identified."""
        short_url = "https://bit.ly/3xYz12"
        normal_url = "https://wikipedia.org"

        self.assertEqual(extract_feature_dict(short_url)["is_shortened"], 1.0)
        self.assertEqual(extract_feature_dict(normal_url)["is_shortened"], 0.0)

    def test_suspicious_keywords_counter(self):
        """Verify suspicious keywords counting."""
        phish_url = "http://bank-account-login-verify.com/password/confirm"
        clean_url = "https://weather.com/forecast"

        phish_cnt = extract_feature_dict(phish_url)["suspicious_keyword_count"]
        clean_cnt = extract_feature_dict(clean_url)["suspicious_keyword_count"]

        self.assertGreaterEqual(phish_cnt, 4.0)
        self.assertEqual(clean_cnt, 0.0)

    def test_punycode_detection(self):
        """Verify IDN Punycode homograph attack detection."""
        punycode_url = "http://xn--pple-43d.com/login"
        regular_url = "https://apple.com"

        self.assertEqual(extract_feature_dict(punycode_url)["has_punycode"], 1.0)
        self.assertEqual(extract_feature_dict(regular_url)["has_punycode"], 0.0)

    def test_entropy_calculation(self):
        """Verify Shannon character entropy calculation."""
        self.assertEqual(calculate_shannon_entropy(""), 0.0)
        self.assertEqual(calculate_shannon_entropy("aaaaaa"), 0.0)
        entropy = calculate_shannon_entropy("abcdef123456")
        self.assertGreater(entropy, 3.0)


if __name__ == "__main__":
    unittest.main()

