
import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report
)

from feature_extractor import extract_feature_vector

# Paths
backend_dir = Path(__file__).resolve().parent
dataset_path = backend_dir / "dataset" / "combined_dataset.csv"
model_path = backend_dir / "phishing_model.pkl"

# Load dataset
df = pd.read_csv(dataset_path).dropna(subset=["url", "label"])
df["url"] = df["url"].astype(str)

# Extract features
X = df["url"].apply(extract_feature_vector).tolist()
y = df["label"].astype(int)

# Split into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# Train model
model = DecisionTreeClassifier(
    max_depth=6,
    min_samples_leaf=20,
    random_state=42,
    class_weight="balanced"
)
model.fit(X_train, y_train)

# Evaluate
predictions = model.predict(X_test)

print("Accuracy:", round(accuracy_score(y_test, predictions), 4))
print("Precision:", round(precision_score(y_test, predictions, zero_division=0), 4))
print("Recall:", round(recall_score(y_test, predictions, zero_division=0), 4))
print("F1 Score:", round(f1_score(y_test, predictions, zero_division=0), 4))
print("\nClassification Report:")
print(classification_report(y_test, predictions, zero_division=0))

# Save model
joblib.dump(model, model_path)
print("Model saved to:", model_path)
