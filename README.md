# SafeURL – Intelligent Phishing URL Detection System

[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB.svg?logo=python&logoColor=white)](https://python.org)
[![LightGBM](https://img.shields.io/badge/Model-LightGBM%20v2.0-brightgreen.svg)](https://lightgbm.readthedocs.io)
[![Test Coverage](https://img.shields.io/badge/Tests-23%20Passed-success.svg)](backend/tests/)
[![Accuracy](https://img.shields.io/badge/Test%20Accuracy-98.2%25-blue.svg)](docs/model_evaluation.md)
[![Chrome MV3](https://img.shields.io/badge/Chrome%20Extension-Manifest%20V3-yellow.svg)](extension/)

**SafeURL** is an enterprise-grade, real-time phishing and malicious URL detection system powered by gradient-boosted decision trees, lexical URL heuristics, an asynchronous FastAPI service layer, a Manifest V3 browser extension, and a cybersecurity analytics React dashboard.

---

## 📌 Table of Contents
- [1. Problem Statement & Motivation](#1-problem-statement--motivation)
- [2. System Architecture](#2-system-architecture)
- [3. Key Features](#3-key-features)
- [4. Machine Learning Methodology](#4-machine-learning-methodology)
  - [4.1 Dataset Details & Leakage Mitigation](#41-dataset-details--leakage-mitigation)
  - [4.2 Model Benchmark & Selection](#42-model-benchmark--selection)
  - [4.3 Final Independent Evaluation](#43-final-independent-evaluation)
- [5. 30-Feature Lexical Extraction Pipeline](#5-30-feature-lexical-extraction-pipeline)
- [6. Project Structure](#6-project-structure)
- [7. Installation & Quick Start](#7-installation--quick-start)
- [8. Chrome Extension Setup](#8-chrome-extension-setup)
- [9. Automated Testing](#9-automated-testing)
- [10. API Specification](#10-api-specification)
- [11. Viva & Academic Presentation Guide](#11-viva--academic-presentation-guide)
- [12. Limitations & Responsible AI Disclaimer](#12-limitations--responsible-ai-disclaimer)

---

## 1. Problem Statement & Motivation

Phishing attacks remain the leading vector for credential harvesting, financial fraud, and ransomware entry. Conventional threat intelligence mechanisms rely heavily on:
1. **Blacklists (Google Safe Browsing, PhishTank)**: Zero-hour attacks bypass static blacklists easily during the critical 2 to 6-hour incubation window before malicious domains are cataloged.
2. **Dynamic Web Scraping / DOM Inspection**: Rendering target websites in sandboxes introduces significant latency (2 to 5 seconds per page) and exposes scanning infrastructure to server-side evasion and anti-analysis scripts.

### SafeURL Solution:
SafeURL executes **100% offline lexical and structural threat analysis** on raw URL strings in under **0.05 milliseconds**, predicting phishing probabilities before the browser establishes a socket connection to potentially hostile infrastructure.

---

## 2. System Architecture

SafeURL connects four modular components across the security stack:

```mermaid
flowchart TD
    subgraph Clients["User & Client Layer"]
        EXT["Chrome Extension (MV3)<br/>Real-Time Threat Badges"]
        DASH["React 18 Dashboard<br/>Telemetry & URL Inspector"]
    end

    subgraph Service["Backend Microservice (FastAPI)"]
        API["REST Endpoints<br/>/predict, /history, /stats"]
        EXTRACT["30-Feature Lexical Extractor<br/>Offline & Network-Free"]
        DB[(SQLite DB<br/>scans.db)]
    end

    subgraph Intelligence["Machine Learning Engine"]
        LGBM["LightGBM Classifier<br/>(250 Trees, GroupShuffleSplit)"]
        THRESH["Tuned Boundary (0.702)<br/>False Positive Minimizer"]
    end

    EXT -->|POST /predict| API
    DASH -->|REST Telemetry & Scans| API
    API --> EXTRACT
    EXTRACT --> LGBM
    LGBM --> THRESH
    THRESH -->|Threat Level & Confidence| API
    API -->|Persist Scan Record| DB
```

---

## 3. Key Features

- **High-Speed Inference**: Evaluates URLs in microseconds without DNS lookups, external APIs, or DOM execution.
- **98.2% Accuracy on Independent Held-Out Test Data**: Evaluated strictly on unseen hostnames using `GroupShuffleSplit`.
- **False-Positive Reduction Engine**: Reduced false positive alerts by **85.5%** (down from 1,321 to 192) via validation-tuned decision thresholds.
- **Manifest V3 Chrome Extension**:
  - Automatically assesses active tab navigations.
  - Per-tab in-memory caching to prevent duplicate evaluations.
  - Color-coded security badges (Crimson `!` for phishing, Emerald `OK` for clean sites).
  - Strict DOM safety: Zero `innerHTML` usage, eliminating client-side XSS.
- **Interactive React Analytics Dashboard**:
  - Overview cards with real-time detection rates and scan volumes.
  - Live interactive URL scanner with extracted feature telemetry.
  - Searchable and filterable scan history log backed by SQLite.
  - Model telemetry tab featuring live confusion matrix and feature importance charts.
- **Production-Ready FastAPI Microservice**:
  - Full OpenAPI / Swagger documentation (`/docs`).
  - Eager artifact loading for sub-millisecond response latency.
  - Built-in SQLite persistence for audit compliance.

---

## 4. Machine Learning Methodology

### 4.1 Dataset Details & Leakage Mitigation

| Metric | url_phish_clean.csv |
| :--- | :--- |
| **Total Records** | 115,227 |
| **Legitimate URLs** | 98,637 (85.6%) |
| **Phishing URLs** | 16,590 (14.4%) |
| **Unique Hostnames** | 103,006 |
| **Duplicates** | 0 |

> **Critical Leakage Mitigation**: Standard random K-Fold splits cause artificial metric inflation because identical root domains appear in both train and test partitions. SafeURL strictly enforces **GroupShuffleSplit on hostname**, guaranteeing that:
> $$\text{Train Hostnames} \cap \text{Test Hostnames} = \emptyset$$

### 4.2 Model Benchmark & Selection

Five models were trained and benchmarked on identical validation data:

| Model Architecture | Accuracy | Phishing Precision | Phishing Recall | Phishing F1-Score | ROC-AUC | Fit Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **LightGBM (Selected)** | **97.58%** | **86.35%** | **93.75%** | **0.8990** | 0.9909 | **0.71s** |
| **XGBoost** | 97.51% | 86.04% | 93.46% | 0.8960 | **0.9914** | 0.74s |
| **Random Forest** | 97.42% | 86.66% | 91.62% | 0.8907 | 0.9914 | 1.85s |
| **Decision Tree** | 96.24% | 78.62% | 92.44% | 0.8497 | 0.9711 | 0.26s |
| **Logistic Regression** | 93.96% | 67.63% | 90.99% | 0.7759 | 0.9761 | 0.36s |

### 4.3 Final Independent Evaluation

The best-performing model (LightGBM) was evaluated on the **22,794 held-out test samples**:

| Evaluation Metric | Legacy Model (Random Forest, 14 Features) | Optimized SafeURL (LightGBM, 30 Features, Tuned) | Improvement |
| :--- | :---: | :---: | :---: |
| **Test Accuracy** | 93.00% | **98.21%** | **+5.21%** |
| **Phishing Precision** | 68.00% | **93.66%** | **+25.66%** |
| **Phishing Recall** | 91.00% | **92.95%** | **+1.95%** |
| **Phishing F1-Score** | 78.00% | **93.30%** | **+15.30%** |
| **ROC-AUC** | ~0.960 | **0.9944** | **+0.034** |
| **PR-AUC** | ~0.890 | **0.9780** | **+0.088** |
| **False Positives** | 1,321 | **192** | **-85.5% (Alert Fatigue Solved)** |

#### Confusion Matrix (Held-out Test Split, N = 22,794):
- **True Negatives (TN)**: 19,551
- **False Positives (FP)**: 192
- **False Negatives (FN)**: 215
- **True Positives (TP)**: 2,836

---

## 5. 30-Feature Lexical Extraction Pipeline

The feature extractor extracts 30 numerical indicators in under 0.05ms:

| # | Feature Name | Description | Phishing Indicator Logic |
| :---: | :--- | :--- | :--- |
| 1 | `url_length` | Total URL character count | Phishing attacks use elongated paths to conceal true targets |
| 2 | `dot_count` | Number of `.` characters | Excess dots signal multi-level subdomain spoofing |
| 3 | `hyphen_count` | Number of `-` characters | Common in brand typosquatting (e.g. `paypal-update.com`) |
| 4 | `at_count` | Number of `@` characters | Obsolete URL syntax used to spoof hostnames |
| 5 | `question_count` | Number of `?` characters | Excessive query parameters masking tokens |
| 6 | `equal_count` | Number of `=` characters | Key-value query parameters |
| 7 | `slash_count` | Number of `/` characters | Deep URL directory nesting |
| 8 | `digit_count` | Count of numeric digits | Random strings and hex hashes in URL |
| 9 | `letter_count` | Count of alphabetic characters | Standard textual representation |
| 10 | `digit_ratio` | Ratio of digits to total length | High digit ratio indicates automated DGA generation |
| 11 | `special_char_count` | Count of `!$%*+~;:_&#=` | Punctuation anomalies in paths |
| 12 | `special_char_ratio` | Ratio of special characters | Heavy obfuscation signal |
| 13 | `hostname_length` | Character length of hostname | Long domain names mimicking established companies |
| 14 | `domain_length` | Length of registered domain part | Identifies lengthy typosquatted registrations |
| 15 | `subdomain_length` | Total length of subdomain string | Used to stack trusted brand names before the root domain |
| 16 | `subdomain_count` | Number of subdomain levels | Legitimate sites rarely exceed 2 subdomains |
| 17 | `path_length` | Character length of path | Deep folder structures hiding malicious PHP scripts |
| 18 | `query_length` | Character length of query string | Length of URL query parameters |
| 19 | `is_https` | 1 if HTTPS, 0 if HTTP | Modern phishing increasingly uses free Let's Encrypt certificates |
| 20 | `has_ip` | 1 if hostname is IPv4/IPv6 | Attackers host temporary servers on raw IP addresses |
| 21 | `has_port` | 1 if non-standard port specified | Non-standard ports (e.g. `:8080`, `:5000`) flag evasion |
| 22 | `is_shortened` | 1 if shortener (bit.ly, t.co) | Shortening masks the ultimate destination URL |
| 23 | `suspicious_tld` | 1 if high-fraud TLD (`.xyz`, `.top`) | Free or low-cost TLDs heavily abused by phishing operators |
| 24 | `suspicious_keyword_count` | Matches for `login`, `verify`, etc. | Credential harvesting intent indicator |
| 25 | `has_suspicious_pattern` | Repeated slashes (`//`) in path | URL parser confusion and redirect tricks |
| 26 | `has_punycode` | 1 if `xn--` in hostname | IDN homograph attack spoofing Cyrillic/Greek characters |
| 27 | `has_encoded_chars` | Percent-encoding (`%20`, `%3D`) | Hex obfuscation to evade string filters |
| 28 | `shannon_entropy` | Character entropy of the URL | High entropy indicates random token or algorithmic generation |
| 29 | `hostname_hyphen_count` | Hyphens specifically in hostname | Classic brand spoofing pattern (`account-chase.com`) |
| 30 | `has_sensitive_keyword_in_host` | Sensitive words in host | Brand names stacked inside hostname |

---

## 6. Project Structure

```
SafeURL/
│
├── backend/
│   ├── api.py                    # Production FastAPI Application & Routes
│   ├── feature_extractor.py      # 30-Feature Lexical Extraction Engine
│   ├── phishing_model_final.pkl  # Active Production Model Artifact
│   │
│   ├── model/
│   │   ├── phishing_model_v2.pkl # Optimized LightGBM Model
│   │   └── model_metadata.json   # Benchmark Metrics & Feature Weights
│   │
│   ├── database/
│   │   ├── db.py                 # SQLite Data Access Layer
│   │   └── scans.db              # Local Persistent Scan Storage
│   │
│   ├── dataset/
│   │   ├── url_phish_clean.csv   # Cleaned 115k Benchmark Dataset
│   │   └── combined_dataset.csv  # Supplementary Dataset
│   │
│   ├── training/
│   │   └── train_and_evaluate.py # GroupShuffleSplit Training & Benchmark Pipeline
│   │
│   └── tests/
│       ├── test_api.py           # Endpoint & Validation Unit Tests
│       ├── test_database.py      # SQLite CRUD & Analytics Tests
│       ├── test_feature_extractor.py # 30-Feature Edge Case Tests
│       └── test_model.py         # Model Loading & Inference Tests
│
├── extension/
│   ├── manifest.json             # Manifest V3 Specification
│   ├── background.js             # Service Worker & Real-time Tab Monitor
│   ├── popup.html                # Cybersecurity Popup Interface
│   ├── popup.js                  # Safe DOM Manipulation Controller
│   ├── styles.css                # Extension Dark Mode Styles
│   └── assets/                   # Extension Shield Icons (16, 48, 128px)
│
├── dashboard/
│   ├── index.html                # React 18 Single-Page Dashboard
│   ├── app.js                    # React UI Components & API Integration
│   ├── styles.css                # Glassmorphism Dark Theme Styles
│   └── package.json              # Optional Node/npm Manifest
│
├── docs/
│   ├── project_architecture.md   # Architectural Blueprint & Flowcharts
│   └── model_evaluation.md       # Full Validation & Benchmark Report
│
├── requirements.txt              # Production Python Dependencies
├── .gitignore                    # Git Exclusion Rules
├── .env.example                  # Environment Configuration Template
└── README.md                     # Comprehensive Documentation
```

---

## 7. Installation & Quick Start

### Prerequisites
- Python 3.10+ (Tested up to Python 3.13)
- Modern Web Browser (Google Chrome, Microsoft Edge, Brave)

### Step 1: Clone and Navigate
```bash
git clone https://github.com/your-username/SafeURL.git
cd SafeURL
```

### Step 2: Install Python Dependencies
```bash
pip install -r requirements.txt
```

### Step 3: Launch the SafeURL Backend
```bash
python -m uvicorn backend.api:app --host 127.0.0.1 --port 8000 --reload
```
Once started:
- **Interactive Swagger API Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- **Web Analytics Dashboard**: [http://127.0.0.1:8000/dashboard](http://127.0.0.1:8000/dashboard)
- **Health Telemetry**: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

---

## 8. Chrome Extension Setup

1. Open Google Chrome and navigate to:
   ```
   chrome://extensions
   ```
2. Enable **Developer mode** using the toggle switch in the top-right corner.
3. Click the **Load unpacked** button in the top-left toolbar.
4. Select the `SafeURL/extension/` directory from your file picker.
5. SafeURL is now active! The shield icon will appear in your Chrome toolbar.
6. Browse the web. When visiting websites, SafeURL automatically evaluates their safety and displays:
   - Green `OK` badge for candidate legitimate websites.
   - Red `!` badge for potential phishing websites.
   - Click the extension icon to view threat confidence, security scheme, and risk telemetry.

---

## 9. Automated Testing

SafeURL includes 23 unit and integration tests. Run the test suite:

```bash
python -m unittest discover -s backend/tests -p "test_*.py" -v
```

All 23 tests execute in under 0.2 seconds:
- Feature extraction accuracy and edge cases (empty strings, raw IPs, Punycode, invalid schemes).
- Model probabilistic predictions and boundary thresholds.
- SQLite database transactions, search, filtering, and statistical aggregations.
- FastAPI endpoints, Pydantic input schemas, and HTTP error codes.

---

## 10. API Specification

### Endpoint: `POST /predict`
Analyzes a URL and saves the scan record to SQLite history.

**Request Body:**
```json
{
  "url": "https://example.com/login"
}
```

**Response Body:**
```json
{
  "url": "https://example.com/login",
  "prediction": 0,
  "result": "Candidate legitimate URL",
  "risk_level": "Low",
  "confidence": 0.9708,
  "phishing_probability": 0.0292,
  "warning": "Experimental machine learning assessment. This prediction does not guarantee website safety or absolute security. Always exercise caution before submitting credentials or sensitive information.",
  "model_version": "2.0.0",
  "scan_id": 14,
  "analyzed_at": "2026-11-13T07:36:15.885058+00:00"
}
```

---

## 11. Viva & Academic Presentation Guide

### Q1: Why use lexical URL features instead of scraping the webpage DOM?
**Answer**: Scraping and parsing webpage HTML requires establishing a TCP connection to potentially hostile servers, downloading page assets, and executing JavaScript. This introduces 2 to 5 seconds of latency, exposes the security system to malicious exploits (drive-by downloads, zero-days), and allows attackers to detect scanners via User-Agent checks. Lexical URL analysis runs in under 0.05ms, evaluates threats before connection establishment, and is immune to dynamic website cloaking.

### Q2: What is data leakage and how did you prevent it?
**Answer**: In URL classification, multiple URLs frequently share the exact same root domain (e.g., `google.com/search`, `google.com/maps`). A standard random split places URLs from the same domain into both training and test sets, artificially inflating test accuracy. SafeURL prevents this by implementing **GroupShuffleSplit on hostname**, guaranteeing that all URLs from any single domain belong exclusively to either the training set or the test set.

### Q3: Why choose LightGBM over Random Forest or Deep Learning?
**Answer**: LightGBM uses leaf-wise tree growth with histogram-based feature binning, providing superior convergence speed and accuracy on tabular data. In our validation benchmarks on 115k samples, LightGBM achieved the highest F1-score (0.8990) and PR-AUC (0.9634) with a training time of just 0.71 seconds (over 2.6x faster than Random Forest).

---

## 12. Limitations & Responsible AI Disclaimer

- **No Guarantee of Absolute Safety**: Machine learning predictions are probabilistic assessments. A "Candidate Legitimate" classification indicates an absence of known phishing patterns, not an endorsement of website trustworthiness.
- **Compromised Legitimate Domains**: If an attacker compromises a high-reputation domain and hosts a phishing page deep within a directory, purely lexical features may yield false negatives. Layered defense (DNS sinkholing, MFA, endpoint protection) remains essential.
- **No Active Blocking**: SafeURL acts as an informational advisory detector. It does not tamper with system firewalls or intercept network packets without explicit user consent.

#   S a f e U R L  
 