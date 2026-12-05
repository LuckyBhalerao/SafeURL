# SafeURL: Machine Learning Model Evaluation & Benchmark Report

## 1. Dataset Quality & Split Methodology

### Dataset Audit
- **Source**: `backend/dataset/url_phish_clean.csv`
- **Total Samples**: 115,227 URLs
- **Legitimate URLs**: 98,637 (85.6%)
- **Phishing URLs**: 16,590 (14.4%)
- **Unique Hostnames**: 103,006
- **Duplicate URLs**: 0

### Leakage Mitigation via GroupShuffleSplit
Standard random train/test splits cause substantial synthetic inflation in reported metrics because multiple URLs belonging to the same root domain appear in both training and test sets. 

SafeURL strictly enforces **GroupShuffleSplit on hostname**:
- **Train + Validation Set**: 92,433 samples (80%)
  - Train: 74,471 samples (80% of Train+Val)
  - Validation: 17,962 samples (20% of Train+Val)
- **Held-Out Test Set**: 22,794 samples (20% of total)
  - Legitimate: 19,743 samples
  - Phishing: 3,051 samples
- **Data Leakage Check**: $\text{Train Hostnames} \cap \text{Test Hostnames} = \emptyset$ (Zero hostname overlap).

---

## 2. Multi-Model Validation Benchmark

Five candidate algorithms were benchmarked on the identical validation split:

| Model Architecture | Accuracy | Phishing Precision | Phishing Recall | Phishing F1-Score | ROC-AUC | PR-AUC | Fit Time (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **LightGBM** (Winner) | **97.58%** | **86.35%** | **93.75%** | **0.8990** | 0.9909 | **0.9634** | **0.71s** |
| **XGBoost** | 97.51% | 86.04% | 93.46% | 0.8960 | **0.9914** | 0.9619 | 0.74s |
| **Random Forest** | 97.42% | 86.66% | 91.62% | 0.8907 | 0.9914 | 0.9565 | 1.85s |
| **Decision Tree** | 96.24% | 78.62% | 92.44% | 0.8497 | 0.9711 | 0.9144 | 0.26s |
| **Logistic Regression** | 93.96% | 67.63% | 90.99% | 0.7759 | 0.9761 | 0.8925 | 0.36s |

**Selection Rationale**: LightGBM outperformed all models in validation F1-score (0.8990) and PR-AUC (0.9634) while maintaining the fastest training latency (0.71 seconds).

---

## 3. Decision Threshold Tuning

In cybersecurity applications, a high false positive rate leads to "alert fatigue" and erodes user trust in security tools. Using the validation set's precision-recall curve, an optimal operating threshold was selected:

$$\text{Threshold}^* = 0.7020$$

---

## 4. Final Evaluation on Held-Out Test Set

The finalized LightGBM model was evaluated on the **22,794 held-out test samples** (completely unseen during training and parameter tuning).

### Performance Metrics Comparison

| Metric | Previous Model (Random Forest, 14 Features) | Optimized Model (LightGBM, 30 Features, Tuned) | Improvement |
| :--- | :---: | :---: | :---: |
| **Overall Accuracy** | 93.0% | **98.21%** | **+5.21%** |
| **Phishing Precision** | 68.0% | **93.66%** | **+25.66%** |
| **Phishing Recall** | 91.0% | **92.95%** | **+1.95%** |
| **Phishing F1-Score** | 78.0% | **93.30%** | **+15.30%** |
| **ROC-AUC** | ~0.96 | **0.9944** | **+0.034** |
| **PR-AUC** | ~0.89 | **0.9780** | **+0.088** |
| **False Positives** | 1,321 | **192** | **-85.5% reduction** |

### Confusion Matrix (Test Set, N = 22,794)

$$\begin{pmatrix} \text{True Negative (TN): } 19,551 & \text{False Positive (FP): } 192 \\ \text{False Negative (FN): } 215 & \text{True Positive (TP): } 2,836 \end{pmatrix}$$

- **True Negatives (TN = 19,551)**: Clean legitimate URLs correctly allowed.
- **False Positives (FP = 192)**: Clean sites erroneously flagged (drastically reduced from 1,321).
- **False Negatives (FN = 215)**: Evasive phishing URLs that bypassed detection.
- **True Positives (TP = 2,836)**: Active phishing attacks successfully detected.

---

## 5. Top 10 Feature Importances

| Feature Name | Split Contribution | Interpretation |
| :--- | :---: | :--- |
| `shannon_entropy` | 2,861 | Measures character randomness; high entropy flags obfuscated tokens and DGA domains |
| `domain_length` | 1,733 | Phishing attackers frequently register excessively long domain names to spoof legitimate brands |
| `subdomain_length` | 1,474 | Long nested subdomains used to conceal malicious root domains |
| `hostname_length` | 1,247 | Overall hostname length correlates strongly with domain spoofing |
| `path_length` | 976 | Deep directory hierarchies masking deceptive landing pages |
| `url_length` | 955 | Total URL character count |
| `letter_count` | 937 | Total alphabetic character frequency |
| `slash_count` | 850 | Depth of URL directory nesting |
| `special_char_ratio` | 718 | Ratio of special characters (`-`, `_`, `=`, `%`, `&`) in URL |
| `dot_count` | 556 | Excessive dot delimiters used in multi-level subdomain spoofing |

