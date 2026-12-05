
import joblib
from pathlib import Path

from feature_extractor import extract_feature_vector

backend_dir = Path(__file__).resolve().parent
model_path = backend_dir / "phishing_model.pkl"

model = joblib.load(model_path)

url = input("Enter a URL to analyze: ").strip()

features = extract_feature_vector(url)
print("Extracted features:", features)
prediction = model.predict([features])[0]
probabilities = model.predict_proba([features])[0]

if prediction == 1:
    print("Prediction: Potential phishing URL")
else:
    print("Prediction: Candidate legitimate URL")

print("Model class probabilities:", model.classes_)
print("Probabilities:", probabilities)

feature_names = [
    "url_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "question_mark_count",
    "equals_count",
    "digit_count",
    "hostname_parts",
    "path_length",
    "query_length",
    "is_https",
    "has_ip",
    "suspicious_word_count",
    "double_slash_pattern"
]

print("\nFeature importance:")
for name, importance in sorted(
    zip(feature_names, model.feature_importances_),
    key=lambda item: item[1],
    reverse=True
):
    print(f"{name}: {importance:.4f}")
