
import pandas as pd
import joblib

from pathlib import Path
from urllib.parse import urlsplit

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

from feature_extractor import extract_feature_vector

backend_dir = Path(__file__).resolve().parent
dataset_path = backend_dir / "dataset" / "url_phish_clean.csv"

df = pd.read_csv(dataset_path)
df["url"] = df["url"].astype(str)

def get_hostname(url):
    parsed = urlsplit(url if "://" in url else "//" + url)
    return (parsed.hostname or "").lower()

df["hostname"] = df["url"].apply(get_hostname)
df = df[df["hostname"] != ""].reset_index(drop=True)

X = df["url"].apply(extract_feature_vector).tolist()
y = df["label"].astype(int)
groups = df["hostname"]

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.2,
    random_state=42
)
train_idx, test_idx = next(splitter.split(X, y, groups))

X_train = [X[i] for i in train_idx]
X_test = [X[i] for i in test_idx]
y_train = y.iloc[train_idx]
y_test = y.iloc[test_idx]

model = RandomForestClassifier(
    n_estimators=150,
    min_samples_leaf=5,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)
predictions = model.predict(X_test)

print("Final model evaluation:")
print(classification_report(y_test, predictions, zero_division=0))
print("Confusion matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))

# Save a separate model; don't overwrite earlier experiments
model_path = backend_dir / "phishing_model_final.pkl"
joblib.dump(model, model_path)

print("\nModel saved to:", model_path)
