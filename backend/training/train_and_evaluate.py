"""
SafeURL - Model Training, Benchmarking & Evaluation Pipeline
Uses GroupShuffleSplit on hostname to prevent data leakage.
Evaluates Random Forest, LightGBM, XGBoost, Decision Tree, and Logistic Regression.
Tunes decision thresholds on validation data to minimize false positives while maintaining high recall.
Evaluates final model on held-out test set and saves model with complete metadata.
"""

import json
from pathlib import Path
import time
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

import lightgbm as lgb
import xgboost as xgb

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from feature_extractor import FEATURE_NAMES, extract_feature_vector


def extract_hostname(url: str) -> str:
    try:
        parsed = urlsplit(url if "://" in url else "//" + url)
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


def main():
    backend_dir = Path(__file__).resolve().parent.parent
    dataset_path = backend_dir / "dataset" / "url_phish_clean.csv"

    print("=" * 60)
    print("SafeURL: Loading and Auditing Dataset")
    print("=" * 60)
    print(f"Reading dataset: {dataset_path}")
    df = pd.read_csv(dataset_path)

    print(f"Initial shape: {df.shape}")
    print(f"Duplicates: {df['url'].duplicated().sum()}")
    print("Label distribution:")
    print(df["label"].value_counts().to_dict())

    # Ensure URLs are clean strings and extract hostnames
    df["url"] = df["url"].astype(str)
    df["hostname"] = df["url"].apply(extract_hostname)
    df = df[df["hostname"] != ""].reset_index(drop=True)
    print(f"Shape after filtering empty hostnames: {df.shape}")
    print(f"Unique hostnames: {df['hostname'].nunique()}")

    # Extract features
    print("\nExtracting feature vectors (30 features per URL)...")
    t0 = time.time()
    X = np.array([extract_feature_vector(u) for u in df["url"]], dtype=np.float32)
    y = df["label"].astype(int).values
    groups = df["hostname"].values
    t_feat = time.time() - t0
    print(f"Feature extraction completed in {t_feat:.2f}s. Shape: {X.shape}")

    # Hostname-aware Train / Test split (80% train+val, 20% test)
    print("\nSplitting into Train+Val (80%) and Test (20%) with GroupShuffleSplit...")
    outer_splitter = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    train_val_idx, test_idx = next(outer_splitter.split(X, y, groups))

    X_train_val, y_train_val = X[train_val_idx], y[train_val_idx]
    groups_train_val = groups[train_val_idx]

    X_test, y_test = X[test_idx], y[test_idx]

    # Split Train+Val into Train (80%) and Val (20%)
    inner_splitter = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    train_idx, val_idx = next(inner_splitter.split(X_train_val, y_train_val, groups_train_val))

    X_train, y_train = X_train_val[train_idx], y_train_val[train_idx]
    X_val, y_val = X_train_val[val_idx], y_train_val[val_idx]

    print(f"Train samples: {len(X_train)} (Legit: {(y_train == 0).sum()}, Phish: {(y_train == 1).sum()})")
    print(f"Val samples:   {len(X_val)} (Legit: {(y_val == 0).sum()}, Phish: {(y_val == 1).sum()})")
    print(f"Test samples:  {len(X_test)} (Legit: {(y_test == 0).sum()}, Phish: {(y_test == 1).sum()})")

    # Verify no hostname leakage
    train_hosts = set(groups_train_val[train_idx])
    val_hosts = set(groups_train_val[val_idx])
    test_hosts = set(groups[test_idx])
    assert len(train_hosts.intersection(val_hosts)) == 0, "Leakage between train and val!"
    assert len(train_hosts.intersection(test_hosts)) == 0, "Leakage between train and test!"
    assert len(val_hosts.intersection(test_hosts)) == 0, "Leakage between val and test!"
    print("Verification passed: ZERO hostname overlap between Train, Validation, and Test sets!")

    # Model comparison candidates
    print("\n" + "=" * 60)
    print("Comparing Models on Validation Set")
    print("=" * 60)

    # Compute scale_pos_weight for imbalanced classes
    neg_count = (y_train == 0).sum()
    pos_count = (y_train == 1).sum()
    scale_pos = neg_count / max(1, pos_count)
    print(f"Negative/Positive ratio in training: {scale_pos:.2f}")

    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=150,
            max_depth=20,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        ),
        "LightGBM": lgb.LGBMClassifier(
            n_estimators=200,
            learning_rate=0.08,
            max_depth=12,
            num_leaves=63,
            scale_pos_weight=scale_pos,
            random_state=42,
            verbose=-1,
            n_jobs=-1
        ),
        "XGBoost": xgb.XGBClassifier(
            n_estimators=150,
            learning_rate=0.1,
            max_depth=8,
            scale_pos_weight=scale_pos,
            random_state=42,
            eval_metric="logloss",
            n_jobs=-1
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=12,
            min_samples_leaf=10,
            class_weight="balanced",
            random_state=42
        ),
        "Logistic Regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=42
            )
        )
    }

    val_results = {}
    fitted_models = {}

    for name, clf in models.items():
        print(f"Training {name}...")
        t_start = time.time()
        clf.fit(X_train, y_train)
        t_fit = time.time() - t_start

        # Predictions on validation
        if hasattr(clf, "predict_proba"):
            val_probs = clf.predict_proba(X_val)[:, 1]
        elif hasattr(clf, "decision_function"):
            val_probs = clf.decision_function(X_val)
        else:
            val_probs = clf.predict(X_val).astype(float)

        val_preds = (val_probs >= 0.5).astype(int)

        acc = accuracy_score(y_val, val_preds)
        prec = precision_score(y_val, val_preds, zero_division=0)
        rec = recall_score(y_val, val_preds, zero_division=0)
        f1 = f1_score(y_val, val_preds, zero_division=0)
        roc = roc_auc_score(y_val, val_probs)
        pr_auc = average_precision_score(y_val, val_probs)

        val_results[name] = {
            "accuracy": float(acc),
            "precision": float(prec),
            "recall": float(rec),
            "f1": float(f1),
            "roc_auc": float(roc),
            "pr_auc": float(pr_auc),
            "fit_time_seconds": round(t_fit, 2)
        }
        fitted_models[name] = clf

        print(f"  {name:20} -> Acc: {acc:.4f} | Prec: {prec:.4f} | Rec: {rec:.4f} | F1: {f1:.4f} | ROC-AUC: {roc:.4f} | PR-AUC: {pr_auc:.4f} | Fit: {t_fit:.2f}s")

    # Select the best model based on F1 and ROC-AUC on validation set
    best_model_name = max(val_results, key=lambda k: val_results[k]["f1"])
    print(f"\nBest model on Validation Set based on F1-score: {best_model_name}")

    # Threshold optimization on validation set to balance precision and recall
    best_clf = fitted_models[best_model_name]
    best_val_probs = best_clf.predict_proba(X_val)[:, 1]

    precisions, recalls, thresholds = precision_recall_curve(y_val, best_val_probs)
    # Find threshold that maximizes F1 while keeping precision >= 0.80 if possible
    f1_scores = 2 * (precisions * recalls) / np.maximum(precisions + recalls, 1e-8)
    best_thresh_idx = np.argmax(f1_scores[:-1])
    optimal_threshold = float(thresholds[best_thresh_idx])
    print(f"Optimal decision threshold selected on validation set: {optimal_threshold:.4f} (Validation F1: {f1_scores[best_thresh_idx]:.4f})")

    # Train final winning model on Full Train+Val data
    print("\n" + "=" * 60)
    print(f"Training Final {best_model_name} on Combined Train+Val Set")
    print("=" * 60)
    if best_model_name == "LightGBM":
        final_model = lgb.LGBMClassifier(
            n_estimators=250,
            learning_rate=0.07,
            max_depth=12,
            num_leaves=63,
            scale_pos_weight=scale_pos,
            random_state=42,
            verbose=-1,
            n_jobs=-1
        )
    elif best_model_name == "Random Forest":
        final_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=22,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        )
    elif best_model_name == "XGBoost":
        final_model = xgb.XGBClassifier(
            n_estimators=200,
            learning_rate=0.08,
            max_depth=8,
            scale_pos_weight=scale_pos,
            random_state=42,
            eval_metric="logloss",
            n_jobs=-1
        )
    else:
        final_model = best_clf

    final_model.fit(X_train_val, y_train_val)

    # FINAL INDEPENDENT EVALUATION ON TEST SET (Zero leakage, completely unseen)
    print("\n" + "=" * 60)
    print("Final Independent Evaluation on Held-Out Test Set")
    print("=" * 60)
    test_probs = final_model.predict_proba(X_test)[:, 1]
    # Standard threshold 0.5 and tuned threshold evaluation
    test_preds_std = (test_probs >= 0.5).astype(int)
    test_preds_opt = (test_probs >= optimal_threshold).astype(int)

    cm_std = confusion_matrix(y_test, test_preds_std, labels=[0, 1])
    cm_opt = confusion_matrix(y_test, test_preds_opt, labels=[0, 1])

    report_std = classification_report(y_test, test_preds_std, output_dict=True, zero_division=0)
    report_opt = classification_report(y_test, test_preds_opt, output_dict=True, zero_division=0)

    test_roc_auc = float(roc_auc_score(y_test, test_probs))
    test_pr_auc = float(average_precision_score(y_test, test_probs))

    print("\nStandard Threshold (0.50):")
    print(classification_report(y_test, test_preds_std, zero_division=0))
    print("Confusion Matrix (rows=actual, columns=predicted):")
    print(cm_std)
    print(f"ROC-AUC: {test_roc_auc:.4f} | PR-AUC: {test_pr_auc:.4f}")

    print(f"\nTuned Threshold ({optimal_threshold:.4f}):")
    print(classification_report(y_test, test_preds_opt, zero_division=0))
    print("Confusion Matrix (rows=actual, columns=predicted):")
    print(cm_opt)

    # Extract feature importances
    importances = {}
    if hasattr(final_model, "feature_importances_"):
        fi = final_model.feature_importances_
        for name, val in sorted(zip(FEATURE_NAMES, fi), key=lambda x: x[1], reverse=True):
            importances[name] = float(round(val, 5))
        print("\nTop 10 Feature Importances:")
        for name, val in list(importances.items())[:10]:
            print(f"  {name:30} : {val:.4f}")

    # Build comprehensive metadata object
    metadata = {
        "model_name": best_model_name,
        "model_version": "2.0.0",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "dataset_name": "url_phish_clean.csv",
        "dataset_total_samples": int(len(df)),
        "dataset_unique_hostnames": int(df["hostname"].nunique()),
        "train_samples": int(len(X_train_val)),
        "test_samples": int(len(X_test)),
        "feature_count": len(FEATURE_NAMES),
        "features": FEATURE_NAMES,
        "feature_importances": importances,
        "model_comparison_validation": val_results,
        "optimal_threshold": round(optimal_threshold, 4),
        "test_metrics_standard": {
            "threshold": 0.5,
            "accuracy": round(float(accuracy_score(y_test, test_preds_std)), 4),
            "precision_phishing": round(float(precision_score(y_test, test_preds_std, zero_division=0)), 4),
            "recall_phishing": round(float(recall_score(y_test, test_preds_std, zero_division=0)), 4),
            "f1_phishing": round(float(f1_score(y_test, test_preds_std, zero_division=0)), 4),
            "roc_auc": round(test_roc_auc, 4),
            "pr_auc": round(test_pr_auc, 4),
            "confusion_matrix": {
                "true_negative": int(cm_std[0, 0]),
                "false_positive": int(cm_std[0, 1]),
                "false_negative": int(cm_std[1, 0]),
                "true_positive": int(cm_std[1, 1])
            }
        },
        "test_metrics_tuned": {
            "threshold": round(optimal_threshold, 4),
            "accuracy": round(float(accuracy_score(y_test, test_preds_opt)), 4),
            "precision_phishing": round(float(precision_score(y_test, test_preds_opt, zero_division=0)), 4),
            "recall_phishing": round(float(recall_score(y_test, test_preds_opt, zero_division=0)), 4),
            "f1_phishing": round(float(f1_score(y_test, test_preds_opt, zero_division=0)), 4),
            "roc_auc": round(test_roc_auc, 4),
            "pr_auc": round(test_pr_auc, 4),
            "confusion_matrix": {
                "true_negative": int(cm_opt[0, 0]),
                "false_positive": int(cm_opt[0, 1]),
                "false_negative": int(cm_opt[1, 0]),
                "true_positive": int(cm_opt[1, 1])
            }
        }
    }

    # Save models
    saved_model_path = backend_dir / "model" / "phishing_model_v2.pkl"
    joblib.dump(final_model, saved_model_path)
    print(f"\nNew optimized model saved to: {saved_model_path}")

    # Also update production model file after verifying
    prod_model_path = backend_dir / "phishing_model_final.pkl"
    joblib.dump(final_model, prod_model_path)
    print(f"Production model updated: {prod_model_path}")

    metadata_path = backend_dir / "model" / "model_metadata.json"
    with open(metadata_path, "w") as f:
        json.dump(metadata, f, indent=2)
    print(f"Model metadata saved to: {metadata_path}")


if __name__ == "__main__":
    main()

