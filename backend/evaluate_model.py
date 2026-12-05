
import pandas as pd
import joblib
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)
from feature_extractor import extract_feature_vector
BASE_DIR = Path(__file__).parent

# Load dataset
df = pd.read_csv(BASE_DIR / "dataset" / "combined_dataset.csv")
df = df.drop_duplicates(subset="url")

# Split data while preserving class proportions
X_train, X_test, y_train, y_test = train_test_split(
    df["url"],
    df["label"],
    test_size=0.2,
    random_state=42,
    stratify=df["label"]
)

# Load existing model
model = joblib.load(BASE_DIR / "phishing_model_final.pkl")

# Extract features for test URLs
X_test_features = [extract_feature_vector(url) for url in X_test]
# Predict
y_pred = model.predict(X_test_features)

print("\n--- SafeURL Model Evaluation ---")
print(f"Test samples: {len(y_test)}")
print(f"Accuracy:  {accuracy_score(y_test, y_pred):.4f}")
print(f"Precision: {precision_score(y_test, y_pred, zero_division=0):.4f}")
print(f"Recall:    {recall_score(y_test, y_pred, zero_division=0):.4f}")
print(f"F1-score:  {f1_score(y_test, y_pred, zero_division=0):.4f}")

print("\nClassification Report:")
print(classification_report(y_test, y_pred, zero_division=0))

print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))
