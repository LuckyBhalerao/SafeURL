
import pandas as pd
import joblib
from pathlib import Path
from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report, confusion_matrix
from feature_extractor import extract_feature_vector

base = Path(__file__).parent
df = pd.read_csv(base / "dataset" / "url_phish_clean.csv")
df["url"] = df["url"].astype(str)

def hostname(url):
    parsed = urlsplit(url if "://" in url else "//" + url)
    return (parsed.hostname or "").lower()

df["hostname"] = df["url"].apply(hostname)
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

X_test = [X[i] for i in test_idx]
y_test = y.iloc[test_idx]

model = joblib.load(base / "phishing_model_final.pkl")
predictions = model.predict(X_test)

print("Held-out test samples:", len(test_idx))
print("\nClassification report:")
print(classification_report(y_test, predictions, zero_division=0))

print("Confusion matrix (rows=actual, columns=predicted):")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))
