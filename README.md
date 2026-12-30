<div align="center">

# 🛡️ SafeURL

**Flags phishing URLs from the link text alone, without visiting the page.**

[![Build](https://github.com/LuckyBhalerao/SafeURL/actions/workflows/tests.yml/badge.svg)](https://github.com/LuckyBhalerao/SafeURL/actions/workflows/tests.yml)
![Version](https://img.shields.io/badge/version-2.1.0-blue)
![License](https://img.shields.io/badge/license-not%20specified-lightgrey)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white)
![LightGBM](https://img.shields.io/badge/Model-LightGBM-brightgreen)
![Chrome MV3](https://img.shields.io/badge/Chrome%20Extension-Manifest%20V3-yellow)

[Features](#-features) • [Quick Start](#-quick-start) • [Usage](#-usage) • [Configuration](#️-configuration) • [Structure](#️-project-structure) • [Contributing](#-contributing) • [License](#-license)

</div>

---

SafeURL is a phishing URL detector that scores a link using 30 lexical and structural features and a LightGBM model, served through a FastAPI backend, a Chrome extension and a React dashboard. It is built for people who want an advisory warning about suspicious links while browsing, and for developers and students exploring machine learning for URL security.

> [!WARNING]
> SafeURL is experimental. A "Candidate legitimate" result means no known phishing pattern was detected, not that the site is safe.

## ✨ Features

- **Check a link without opening it:** no DNS lookups, external APIs or page rendering.
- **Check the page you are on:** click the extension icon to get an `OK` or `!` verdict.
- **Inspect the reasoning inputs:** the dashboard scanner displays the features extracted from a URL.
- **Review past scans:** search and filter a history stored in SQLite.
- **Monitor the model:** view a confusion matrix and feature importance charts.
- **Integrate with your own tools:** call a REST API documented with Swagger at `/docs`.

### 📊 Model performance

Results on 22,794 held-out samples, split by hostname so that no hostname appears in both training and test data:

| Accuracy | Precision | Recall | F1-score | ROC-AUC | PR-AUC |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **98.21%** | **93.66%** | **92.95%** | **93.30%** | **0.9944** | **0.9780** |

Precision, recall and F1-score refer to the phishing class. See the [full evaluation report](docs/model_evaluation.md).

<details>
<summary><b>Confusion matrix and dataset</b></summary>

| | Predicted legitimate | Predicted phishing |
| :--- | :---: | :---: |
| **Actually legitimate** | 19,551 | 192 |
| **Actually phishing** | 215 | 2,836 |

The dataset (`url_phish_clean.csv`) holds 115,227 unique URLs: 98,637 legitimate (85.6%) and 16,590 phishing (14.4%), across 103,006 hostnames.

</details>

<details>
<summary><b>Model comparison (validation data)</b></summary>

| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC | Fit time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **LightGBM (selected)** | **97.58%** | 86.35% | **93.75%** | **0.8990** | 0.9909 | 0.71 s |
| XGBoost | 97.51% | 86.04% | 93.46% | 0.8960 | 0.9914 | 0.74 s |
| Random Forest | 97.42% | 86.66% | 91.62% | 0.8907 | 0.9914 | 1.85 s |
| Decision Tree | 96.24% | 78.62% | 92.44% | 0.8497 | 0.9711 | 0.26 s |
| Logistic Regression | 93.96% | 67.63% | 90.99% | 0.7759 | 0.9761 | 0.36 s |

</details>

## 🚀 Quick Start

**Prerequisites:** Python 3.10+ and Google Chrome, Microsoft Edge or Brave.

### 1. Clone and install

```bash
git clone https://github.com/LuckyBhalerao/SafeURL.git
cd SafeURL
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Start the backend

```bash
python -m uvicorn backend.api:app --host 127.0.0.1 --port 8001 --reload
```

| Service | URL |
| :--- | :--- |
| Dashboard | <http://127.0.0.1:8001/dashboard> |
| API docs (Swagger) | <http://127.0.0.1:8001/docs> |
| Health check | <http://127.0.0.1:8001/health> |

### 3. Load the browser extension

1. Open `chrome://extensions`.
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select the [`extension/`](extension/) folder.
4. Open a website and click the SafeURL icon.

## 💡 Usage

### Example 1: Check a suspicious link before opening it

```bash
curl -X POST http://127.0.0.1:8001/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/login"}'
```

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

### Example 2: Screen a list of links from a reported email

```python
import json
from urllib.request import Request, urlopen

links = [
    "https://example.com/login",
    "http://account-verify.example.xyz/update",
]

for link in links:
    request = Request(
        "http://127.0.0.1:8001/predict",
        data=json.dumps({"url": link}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(request) as response:
        result = json.load(response)
    print(f"{result['risk_level']:<8} {result['phishing_probability']:.2%}  {link}")
```

### Example 3: Review scan activity

```bash
curl http://127.0.0.1:8001/history
curl http://127.0.0.1:8001/stats
```

<!-- TODO: Document query parameters and response formats for /history and /stats -->

> [!NOTE]
> Every `/predict` call is saved to the local SQLite history. This includes checks made by the extension. The API has no authentication, so anyone who can reach it can read or delete the history.

### Known limitations

- A phishing page hosted on a compromised, reputable domain may go undetected.
- SafeURL is advisory only. It does not block pages or change firewall settings.
- Keep other defenses in place, such as MFA, DNS filtering and endpoint protection.

## ⚙️ Configuration

| Setting | Where | Default | Description |
| :--- | :--- | :--- | :--- |
| `DATABASE_URL` | Environment variable | unset | PostgreSQL connection string. SQLite is used when unset |
| `--host` | Uvicorn option | `127.0.0.1` | Interface the API listens on |
| `--port` | Uvicorn option | `8000` (Uvicorn) | Port for the API and dashboard. This guide uses `8001` |
| `custom_api_url` | Extension local storage | unset | Extra backend for checks made from the popup |

[`.env.example`](.env.example) also lists other variables, but the backend code does not currently read them. See the [deployment guide](docs/deployment.md) for Render, Vercel and Docker.

## 🗂️ Project Structure

```text
SafeURL/
├── backend/
│   ├── api.py                     # FastAPI application and routes
│   ├── feature_extractor.py       # 30-feature lexical extractor
│   ├── phishing_model_final.pkl   # Model loaded by the API
│   ├── model/                     # LightGBM model and metadata
│   ├── database/                  # SQLite access layer and scans.db
│   ├── dataset/                   # Training and supplementary data
│   ├── training/                  # Training and benchmark pipeline
│   └── tests/                     # API, database, feature and model tests
├── extension/                     # Chrome extension (Manifest V3)
├── dashboard/                     # React 18 dashboard
├── docs/                          # Architecture and evaluation reports
├── Dockerfile                     # Container build
├── render.yaml                    # Render deployment blueprint
├── requirements.txt               # Python dependencies
├── .env.example                   # Environment template
└── README.md
```

### How it works

```mermaid
flowchart LR
    EXT[Chrome extension] -->|POST /predict| API[FastAPI]
    DASH[React dashboard] --> API
    API --> FEAT[30-feature extractor]
    FEAT --> MODEL[LightGBM, 250 trees]
    MODEL --> THRESH[Threshold 0.702]
    THRESH -->|risk level| API
    API --> DB[(SQLite)]
```

Read more in the [architecture notes](docs/project_architecture.md).

<details>
<summary><b>The 30 features</b></summary>

| Group | Features |
| :--- | :--- |
| Length | `url_length`, `hostname_length`, `domain_length`, `subdomain_length`, `path_length`, `query_length` |
| Character counts | `dot_count`, `hyphen_count`, `at_count`, `question_count`, `equal_count`, `slash_count`, `digit_count`, `letter_count`, `special_char_count` |
| Ratios and randomness | `digit_ratio`, `special_char_ratio`, `shannon_entropy` |
| Host structure | `subdomain_count`, `hostname_hyphen_count`, `has_ip`, `has_port`, `has_punycode`, `suspicious_tld` |
| Intent and obfuscation | `is_https`, `is_shortened`, `suspicious_keyword_count`, `has_sensitive_keyword_in_host`, `has_suspicious_pattern`, `has_encoded_chars` |

</details>

## 🤝 Contributing

1. Set up your environment using [Quick Start](#-quick-start).
2. Create a branch for your change.
3. Run the 28 unit and integration tests:

```bash
python -m unittest discover -s backend/tests -p "test_*.py" -v
```

4. Open a pull request describing what changed and why.

The training pipeline is in [`backend/training/train_and_evaluate.py`](backend/training/train_and_evaluate.py).

The dataset CSV files are not included in the repository, so retraining needs your own copy at `backend/dataset/url_phish_clean.csv`.

<!-- TODO: Explain where to get the dataset, and add code style rules -->

## 📄 License

<!-- TODO: Choose a license (for example MIT or Apache 2.0), add a LICENSE file and link it here -->

License not yet specified.
