"""
Unit Tests for SQLite Scan History Database Layer
"""

import unittest
import sys
from pathlib import Path

# Add backend directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database import db


class TestDatabase(unittest.TestCase):
    def setUp(self):
        """Ensure database schema exists before tests."""
        db.init_db()

    def test_save_and_retrieve_scan(self):
        """Verify inserting a scan and fetching it by ID."""
        test_url = "https://unit-test-example.com/login"
        scan_id = db.save_scan(
            url=test_url,
            prediction=1,
            result="Potential phishing URL",
            risk_level="High",
            confidence=0.965,
            model_version="2.0.0",
            features={"url_length": 35.0, "dot_count": 2.0}
        )
        self.assertIsNotNone(scan_id)
        self.assertGreater(scan_id, 0)

        record = db.get_scan_by_id(scan_id)
        self.assertIsNotNone(record)
        self.assertEqual(record["url"], test_url)
        self.assertEqual(record["prediction"], 1)
        self.assertEqual(record["risk_level"], "High")
        self.assertAlmostEqual(record["confidence"], 0.965, places=3)
        self.assertIsInstance(record["features"], dict)
        self.assertEqual(record["features"]["url_length"], 35.0)

    def test_history_search_and_pagination(self):
        """Verify history querying, substring search, and risk filtering."""
        db.save_scan(
            url="https://bank-fake-portal.xyz/test",
            prediction=1,
            result="Potential phishing URL",
            risk_level="High",
            confidence=0.99,
            model_version="2.0.0"
        )
        db.save_scan(
            url="https://legitimate-site.org/home",
            prediction=0,
            result="Candidate legitimate URL",
            risk_level="Low",
            confidence=0.95,
            model_version="2.0.0"
        )

        # Search by keyword
        res_search = db.get_history(search="bank-fake")
        self.assertGreaterEqual(res_search["total"], 1)
        self.assertTrue(any("bank-fake" in item["url"] for item in res_search["items"]))

        # Filter by risk
        res_high = db.get_history(risk_filter="High")
        for item in res_high["items"]:
            self.assertEqual(item["risk_level"].lower(), "high")

    def test_statistics_aggregation(self):
        """Verify that real-time statistics accurately compute totals and percentages."""
        stats = db.get_statistics()
        self.assertIn("total_scans", stats)
        self.assertIn("phishing_count", stats)
        self.assertIn("legitimate_count", stats)
        self.assertIn("risk_distribution", stats)
        self.assertEqual(
            stats["total_scans"],
            stats["phishing_count"] + stats["legitimate_count"]
        )

    def test_scan_source_and_distribution(self):
        """Verify scan_source persistence and distribution aggregations."""
        test_url = "https://extension-source-test.org/check"
        scan_id = db.save_scan(
            url=test_url,
            prediction=0,
            result="Candidate legitimate URL",
            risk_level="Low",
            confidence=0.98,
            model_version="2.0.0",
            scan_source="extension"
        )
        self.assertIsNotNone(scan_id)
        record = db.get_scan_by_id(scan_id)
        self.assertEqual(record["scan_source"], "extension")

        dist = db.get_distribution_stats()
        self.assertIn("source_distribution", dist)
        self.assertGreaterEqual(dist["source_distribution"].get("extension", 0), 1)

    def test_daily_stats_aggregation(self):
        """Verify daily stats aggregation returns correct keys."""
        daily = db.get_daily_stats(days=7)
        self.assertIsInstance(daily, list)
        for entry in daily:
            self.assertIn("date", entry)
            self.assertIn("total", entry)
            self.assertIn("phishing", entry)
            self.assertIn("legitimate", entry)


if __name__ == "__main__":
    unittest.main()

