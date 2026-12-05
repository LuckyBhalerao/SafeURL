"""
SafeURL - End-to-End System Verification Suite
Validates all 15 core integration points across the running backend (8001),
ML model inference, database telemetry, Chrome extension ZIP packaging,
permissions safety, and real-time dashboard endpoints.
"""

import json
from pathlib import Path
import sqlite3
import sys
import urllib.request
import zipfile

BASE_URL = "http://127.0.0.1:8001"


def main():
    print("=" * 76)
    print("              SAFEURL COMPREHENSIVE END-TO-END VERIFICATION               ")
    print("=" * 76)

    passed_tests = []
    failed_tests = []

    def run_test(name, fn):
        try:
            fn()
            passed_tests.append(name)
            print(f"[PASS] {name}")
        except Exception as e:
            failed_tests.append((name, str(e)))
            print(f"[FAIL] {name}: {e}")

    # TEST 1: Backend Health
    def test1():
        with urllib.request.urlopen(f"{BASE_URL}/health", timeout=5) as r:
            assert r.status == 200
            d = json.loads(r.read())
            assert d["status"] == "healthy"
            assert d["model_loaded"] is True
            assert d["features_count"] == 30
    run_test("TEST 1: Backend Health Endpoint (GET /health)", test1)

    # TEST 2: URL Prediction Endpoint (Legitimate URL)
    def test2():
        req_data = json.dumps({"url": "https://google.com", "source": "dashboard"}).encode("utf-8")
        req = urllib.request.Request(
            f"{BASE_URL}/predict",
            data=req_data,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200
            d = json.loads(r.read())
            assert d["prediction"] == 0
            assert d["risk_level"] == "Low"
            assert d["confidence"] >= 0.75
    run_test("TEST 2: URL Prediction Endpoint (POST /predict - Candidate Legitimate)", test2)

    # TEST 3: Dashboard Web Route Availability
    def test3():
        with urllib.request.urlopen(f"{BASE_URL}/dashboard/", timeout=5) as r:
            assert r.status == 200
            html = r.read().decode("utf-8")
            assert "SafeURL" in html
            assert "app.js" in html
    run_test("TEST 3: Dashboard Web Route (GET /dashboard/)", test3)

    # TEST 4: Phishing Threat Detection and Scoring
    def test4():
        phish_url = "http://paypal-verification-account-login.tk/auth/signin.php?user=victim"
        req_data = json.dumps({"url": phish_url, "source": "dashboard"}).encode("utf-8")
        req = urllib.request.Request(
            f"{BASE_URL}/predict",
            data=req_data,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200
            d = json.loads(r.read())
            assert d["prediction"] == 1
            assert d["risk_level"] in ("Medium", "High")
            assert d["confidence"] > 0.85
    run_test("TEST 4: Phishing Threat Detection (POST /predict - Potential Phishing)", test4)

    # TEST 5: SQLite Persistence in scans.db
    def test5():
        db_path = Path(__file__).resolve().parent.parent / "database" / "scans.db"
        assert db_path.exists(), "scans.db does not exist"
        conn = sqlite3.connect(str(db_path))
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM scan_history")
        count = c.fetchone()[0]
        assert count > 0, "No records in scan_history"
        conn.close()
    run_test("TEST 5: SQLite Database Persistence in scans.db", test5)

    # TEST 6: Scan History Retrieval
    def test6():
        with urllib.request.urlopen(f"{BASE_URL}/history?limit=10", timeout=5) as r:
            assert r.status == 200
            d = json.loads(r.read())
            assert "total" in d
            assert len(d["items"]) > 0
    run_test("TEST 6: Scan History Retrieval (GET /history)", test6)

    # TEST 7: Chrome Extension Manifest V3 & Asset Integrity
    def test7():
        ext_dir = Path(__file__).resolve().parent.parent.parent / "extension"
        manifest_path = ext_dir / "manifest.json"
        assert manifest_path.exists(), "manifest.json missing"
        d = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert d["manifest_version"] == 3
        assert any("8001" in perm for perm in d["host_permissions"])
        assert (ext_dir / "background.js").exists()
        assert (ext_dir / "popup.html").exists()
        assert (ext_dir / "popup.js").exists()
        assert (ext_dir / "styles.css").exists()
        assert (ext_dir / "assets" / "icon128.png").exists()
    run_test("TEST 7: Chrome Extension Manifest V3 & Assets Integrity", test7)

    # TEST 8: Extension Background Worker Endpoint Configuration
    def test8():
        ext_dir = Path(__file__).resolve().parent.parent.parent / "extension"
        bg_code = (ext_dir / "background.js").read_text(encoding="utf-8")
        assert "http://127.0.0.1:8001/predict" in bg_code
    run_test("TEST 8: Extension Background Worker Endpoint Configuration", test8)

    # TEST 9: Extension Popup DOM Security & Endpoint Configuration
    def test9():
        ext_dir = Path(__file__).resolve().parent.parent.parent / "extension"
        popup_code = (ext_dir / "popup.js").read_text(encoding="utf-8")
        assert "http://127.0.0.1:8001/predict" in popup_code
        assert "innerHTML" not in popup_code
    run_test("TEST 9: Extension Popup DOM Security & Endpoint Configuration", test9)

    # TEST 10: Extension Permissions Privacy Audit (Strict Minimum Permissions)
    def test10():
        ext_dir = Path(__file__).resolve().parent.parent.parent / "extension"
        manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        perms = manifest.get("permissions", [])
        assert "activeTab" in perms, "Missing activeTab permission"
        assert "storage" in perms, "Missing storage permission"
        assert "tabs" not in perms, "Invasive 'tabs' permission detected! Remove it to protect privacy."
    run_test("TEST 10: Extension Privacy Audit (No 'tabs' permission, activeTab only)", test10)

    # TEST 11: Chrome Extension Download Endpoint
    def test11():
        req = urllib.request.Request(f"{BASE_URL}/api/extension/download")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200
            assert "zip" in r.headers.get("Content-Type", "").lower()
            data = r.read()
            assert len(data) > 5000, "ZIP size is unusually small"
            assert data[:4] == b"PK\x03\x04", "Invalid ZIP signature"
    run_test("TEST 11: Chrome Extension ZIP Package Download (GET /api/extension/download)", test11)

    # TEST 12: Real-Time Daily Analytics Endpoint
    def test12():
        with urllib.request.urlopen(f"{BASE_URL}/stats/daily?days=7", timeout=5) as r:
            assert r.status == 200
            d = json.loads(r.read())
            assert isinstance(d, list)
            if len(d) > 0:
                assert "date" in d[0]
                assert "total" in d[0]
                assert "phishing" in d[0]
                assert "legitimate" in d[0]
    run_test("TEST 12: Daily Scan Analytics Endpoint (GET /stats/daily)", test12)

    # TEST 13: Source & Risk Distribution Analytics
    def test13():
        with urllib.request.urlopen(f"{BASE_URL}/stats/distribution", timeout=5) as r:
            assert r.status == 200
            d = json.loads(r.read())
            assert "risk_distribution" in d
            assert "source_distribution" in d
            assert "Low" in d["risk_distribution"]
            assert "High" in d["risk_distribution"]
    run_test("TEST 13: Source & Risk Distribution Endpoint (GET /stats/distribution)", test13)

    # TEST 14: Extension Source Attribution & Persistence
    def test14():
        ext_url = "https://verified-extension-scan.test/account"
        req_data = json.dumps({"url": ext_url, "source": "extension"}).encode("utf-8")
        req = urllib.request.Request(
            f"{BASE_URL}/predict",
            data=req_data,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200
            d = json.loads(r.read())
            scan_id = d.get("scan_id")
            assert scan_id is not None

        # Verify scan detail returns scan_source: extension
        with urllib.request.urlopen(f"{BASE_URL}/history/{scan_id}", timeout=5) as r:
            assert r.status == 200
            detail = json.loads(r.read())
            assert detail.get("scan_source") == "extension"
    run_test("TEST 14: Extension Source Attribution (POST /predict with source='extension')", test14)

    # TEST 15: Extension ZIP Internal Structure Validation
    def test15():
        root_zip = Path(__file__).resolve().parent.parent.parent / "SafeURL-Chrome-Extension.zip"
        assert root_zip.exists(), "Root SafeURL-Chrome-Extension.zip missing"
        with zipfile.ZipFile(root_zip, "r") as zf:
            namelist = zf.namelist()
            assert "manifest.json" in namelist, "manifest.json missing at root of ZIP"
            assert "background.js" in namelist
            assert "popup.html" in namelist
            assert "popup.js" in namelist
            assert "styles.css" in namelist
            assert "assets/icon128.png" in namelist
    run_test("TEST 15: Extension ZIP Archive Root Structure & File Integrity", test15)

    print("=" * 76)
    print(f"Results: {len(passed_tests)} PASSED, {len(failed_tests)} FAILED")
    print("=" * 76)

    return 0 if len(failed_tests) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
