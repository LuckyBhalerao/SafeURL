"""
Unit and Integration Tests for SafeURL FastAPI Endpoints
"""

import unittest
import sys
from pathlib import Path
from pydantic import ValidationError
from fastapi import HTTPException

# Add backend directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api import (
    URLRequest,
    clear_scan_history,
    download_chrome_extension,
    get_analytics,
    get_daily_scan_stats,
    get_distribution_analytics,
    get_model_information,
    get_scan_detail,
    get_scan_history,
    health,
    predict_url,
    root
)
from database import db


class TestAPIEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()

    def test_root_endpoint(self):
        """Verify root endpoint metadata and status."""
        res = root()
        self.assertEqual(res["service"], "SafeURL API")
        self.assertEqual(res["status"], "operational")
        self.assertIn("version", res)

    def test_health_endpoint(self):
        """Verify health check returns healthy status with loaded model."""
        res = health()
        self.assertEqual(res["status"], "healthy")
        self.assertTrue(res["model_loaded"])
        self.assertIn("LightGBM", res["model_name"])
        self.assertEqual(res["features_count"], 30)

    def test_predict_legitimate_url(self):
        """Verify prediction structure for legitimate domains."""
        req = URLRequest(url="https://www.google.com")
        res = predict_url(req)

        self.assertEqual(res["url"], "https://www.google.com")
        self.assertEqual(res["prediction"], 0)
        self.assertEqual(res["result"], "Candidate legitimate URL")
        self.assertEqual(res["risk_level"], "Low")
        self.assertGreaterEqual(res["confidence"], 0.75)
        self.assertIn("warning", res)
        self.assertIsNotNone(res["scan_id"])

    def test_predict_phishing_url(self):
        """Verify prediction structure for flagrant phishing patterns."""
        req = URLRequest(url="http://paypal-verification-account-update.tk/banking/auth.php")
        res = predict_url(req)

        self.assertEqual(res["prediction"], 1)
        self.assertEqual(res["result"], "Potential phishing URL")
        self.assertIn(res["risk_level"], ["Medium", "High"])
        self.assertGreaterEqual(res["confidence"], 0.70)
        self.assertGreaterEqual(res["phishing_probability"], 0.70)

    def test_predict_validation_errors(self):
        """Verify invalid or malformed URL inputs trigger proper validation errors."""
        # Pydantic length validation
        with self.assertRaises(ValidationError):
            URLRequest(url="")

        # Non-HTTP/HTTPS scheme
        with self.assertRaises(HTTPException) as ctx_ftp:
            req_ftp = URLRequest(url="ftp://fileserver.example.com/download")
            predict_url(req_ftp)
        self.assertEqual(ctx_ftp.exception.status_code, 400)

        # Missing hostname
        with self.assertRaises(HTTPException) as ctx_missing:
            req_missing = URLRequest(url="https://")
            predict_url(req_missing)
        self.assertEqual(ctx_missing.exception.status_code, 400)

    def test_history_and_analytics_endpoints(self):
        """Verify scan history retrieval, scan details, and analytics calculations."""
        # Insert known test record
        req = URLRequest(url="https://test-example-domain.org/page")
        pred = predict_url(req)
        scan_id = pred["scan_id"]

        # Fetch history
        hist = get_scan_history(limit=10, offset=0, search="test-example-domain")
        self.assertGreaterEqual(hist["total"], 1)
        self.assertTrue(any(item["id"] == scan_id for item in hist["items"]))

        # Fetch scan detail
        detail = get_scan_detail(scan_id)
        self.assertEqual(detail["id"], scan_id)
        self.assertIn("features", detail)

        # 404 on missing scan ID
        with self.assertRaises(HTTPException) as ctx_404:
            get_scan_detail(99999999)
        self.assertEqual(ctx_404.exception.status_code, 404)

        # Verify analytics stats
        stats = get_analytics()
        self.assertGreaterEqual(stats["total_scans"], 1)

    def test_model_info_endpoint(self):
        """Verify model telemetry metadata endpoint."""
        info = get_model_information()
        self.assertIn("model_name", info)
        self.assertIn("feature_count", info)
        self.assertEqual(info["feature_count"], 30)

    def test_daily_and_distribution_endpoints(self):
        """Verify daily activity and source/risk distribution endpoints."""
        daily = get_daily_scan_stats(days=7)
        self.assertIsInstance(daily, list)
        if len(daily) > 0:
            self.assertIn("date", daily[0])
            self.assertIn("total", daily[0])

        dist = get_distribution_analytics()
        self.assertIn("risk_distribution", dist)
        self.assertIn("source_distribution", dist)

    def test_extension_download_endpoint(self):
        """Verify the Chrome extension ZIP package response."""
        res = download_chrome_extension()
        self.assertEqual(res.media_type, "application/zip")
        self.assertIn("SafeURL-Chrome-Extension.zip", res.path)

    def test_predict_with_extension_source(self):
        """Verify predict endpoint handles and records 'extension' scan source."""
        req = URLRequest(url="https://github.com/security", source="extension")
        res = predict_url(req)
        self.assertEqual(res["url"], "https://github.com/security")
        self.assertIsNotNone(res["scan_id"])

        detail = get_scan_detail(res["scan_id"])
        self.assertEqual(detail.get("scan_source"), "extension")


if __name__ == "__main__":
    unittest.main()

