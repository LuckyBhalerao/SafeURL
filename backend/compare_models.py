
import pandas as pd
from pathlib import Path
from urllib.parse import urlsplit

from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (
    precision_score, recall_score, f1_score, accuracy_score
)

from feature_extractor import extract_feature_vector

base = Path(__file__).resolve().parent
df = pd.read_csv(base / "dataset" / "url_phish_clean.csv")

def hostname(url):
    return (urlsplit(url if "://" in url else "//" + url).hostname or "").lower()

df["hostname"] = df["url"].astype(str).apply(hostname)
df = df[df["hostname"] != ""].reset_index(drop=True)

X = df["url"].apply(extract_feature_vector).tolist()
y = df["label"].astype(int)
groups = df["hostname"]

splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
train_idx, test_idx = next(splitter.split(X, y, groups))

X_train = [X[i] for i in train_idx]
X_test = [X[i] for i in test_idx]
y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

models = {
    "Decision Tree": DecisionTreeClassifier(
        max_depth=10, min_samples_leaf=20,
        class_weight="balanced", random_state=42
    ),
    "Random Forest": RandomForestClassifier(
        n_estimators=150, min_samples_leaf=5,
        class_weight="balanced", random_state=42, n_jobs=-1
    ),
    "Logistic Regression": make_pipeline(
        StandardScaler(),
        LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=42
        )
    )
}

for name, model in models.items():
    model.fit(X_train, y_train)
    pred = model.predict(X_test)

    print(f"\n{name}")
    print("Accuracy:", round(accuracy_score(y_test, pred), 4))
    print("Precision:", round(precision_score(y_test, pred, zero_division=0), 4))
    print("Recall:", round(recall_score(y_test, pred, zero_division=0), 4))
    print("F1:", round(f1_score(y_test, pred, zero_division=0), 4))
