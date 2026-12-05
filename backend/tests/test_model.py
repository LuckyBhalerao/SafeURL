"""
Unit Tests for Machine Learning Model Loading and Inference
"""

import unittest
import sys
from pathlib import Path
import joblib

# Add backend directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from feature_extractor import FEATURE_NAMES, extract_feature_vector


class TestMLModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        backend_dir = Path(__file__).resolve().parent.parent
        cls.model_path = backend_dir / "phishing_model_final.pkl"
        cls.assertTrue(cls, cls.model_path.exists(), "Model file phishing_model_final.pkl not found")
        cls.model = joblib.load(cls.model_path)

    def test_model_predict_proba_available(self):
        """Verify model supports probabilistic prediction."""
        self.assertTrue(hasattr(self.model, "predict_proba"))

    def test_legitimate_url_inference(self):
        """Verify inference on known benign domains."""
        url = "https://www.google.com"
        vec = extract_feature_vector(url)
        import pandas as pd
        X = pd.DataFrame([vec], columns=FEATURE_NAMES)
        probs = self.model.predict_proba(X)[0]
        # Phishing probability should be low
        self.assertLess(probs[1], 0.35)

    def test_phishing_url_inference(self):
        """Verify inference on flagrant phishing patterns."""
        phish_url = "http://paypal-verification-account-update.tk/signin.php?user=admin"
        vec = extract_feature_vector(phish_url)
        import pandas as pd
        X = pd.DataFrame([vec], columns=FEATURE_NAMES)
        probs = self.model.predict_proba(X)[0]
        # Phishing probability should be high
        self.assertGreater(probs[1], 0.70)


if __name__ == "__main__":
    unittest.main()

