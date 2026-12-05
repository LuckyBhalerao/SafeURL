
import pandas as pd
import joblib

from pathlib import Path
from urllib.parse import urlsplit

from sklearn.model_selection import GroupShuffleSplit
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

from feature_extractor import extract_feature_vector

backend_dir = Path(__file__).resolve().parent
data_path = backend_dir / "dataset" / "url_phish_clean.csv"
model_path = backend_dir / "phishing_model_v3.pkl"

df = pd.read_csv(data_path)
df["url"] = df["url"].astype(str)

# Group URLs by hostname to reduce hostname overlap
def get_hostname(url):
    parsed = urlsplit(url if "://" in url else "//" + url)
    return (parsed.hostname or "").lower()

df["hostname"] = df["url"].apply(get_hostname)
df = df[df["hostname"] != ""].reset_index(drop=True)

X = df["url"].apply(extract_feature_vector).tolist()
y = df["label"].astype(int)
groups = df["hostname"]

# Split by hostname rather than randomly by URL
splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.2,
    random_state=42
)

train_idx, test_idx = next(splitter.split(X, y, groups=groups))

X_train = [X[i] for i in train_idx]
X_test = [X[i] for i in test_idx]
y_train = y.iloc[train_idx]
y_test = y.iloc[test_idx]

print("Training URLs:", len(train_idx))
print("Testing URLs:", len(test_idx))
print("Shared hostnames:",
      len(set(groups.iloc[train_idx]) & set(groups.iloc[test_idx])))

model = DecisionTreeClassifier(
    max_depth=10,
    min_samples_leaf=20,
    class_weight="balanced",
    random_state=42
)

model.fit(X_train, y_train)
predictions = model.predict(X_test)

print("\nAccuracy:", round(accuracy_score(y_test, predictions), 4))
print("Precision:", round(precision_score(y_test, predictions, zero_division=0), 4))
print("Recall:", round(recall_score(y_test, predictions, zero_division=0), 4))
print("F1 Score:", round(f1_score(y_test, predictions, zero_division=0), 4))

print("\nConfusion matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))

print("\nClassification report:")
print(classification_report(y_test, predictions, zero_division=0))

joblib.dump(model, model_path)
print("\nModel saved to:", model_path)
