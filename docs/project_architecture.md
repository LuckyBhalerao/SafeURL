# SafeURL: Architecture & System Design Document

## 1. System Overview

SafeURL is an end-to-end, real-time phishing detection system combining offline lexical feature extraction, gradient-boosted machine learning, an asynchronous FastAPI service layer, an MV3 browser extension, an interactive React analytics dashboard, and persistent SQLite scan history.

```mermaid
flowchart TD
    subgraph Clients["Client Layer"]
        EXT["Chrome Extension (Manifest V3)"]
        DASH["React 18 Analytics Dashboard"]
    end

    subgraph Backend["FastAPI Security Microservice"]
        API["FastAPI REST Endpoints (/predict, /history, /stats)"]
        VAL["Pydantic Input Validation"]
        EXTRACT["30-Feature Lexical Extractor"]
    end

    subgraph Intelligence["Machine Learning Engine"]
        LGBM["LightGBM Classifier (v2.0.0)"]
        THRESH["Tuned Decision Boundary (0.702)"]
    end

    subgraph Storage["Persistent Layer"]
        SQLITE["SQLite Database (scans.db)"]
        META["Model Metadata & Confusion Matrix"]
    end

    EXT -->|HTTP POST /predict| API
    DASH -->|Fetch Telemetry & History| API
    API --> VAL
    VAL --> EXTRACT
    EXTRACT --> LGBM
    LGBM --> THRESH
    THRESH -->|Structured Risk & Confidence| API
    API -->|Save Scan Record| SQLITE
    API -->|Read Performance Metrics| META
```

---

## 2. Component Breakdown

### A. Feature Extraction Engine (`backend/feature_extractor.py`)
- **Zero-Network Lexical Analysis**: Extracts 30 numerical attributes directly from URL strings in under 0.05 milliseconds without making DNS or external HTTP queries (eliminating request-smuggling and SSRF risks).
- **Core Signal Categories**:
  1. **Entropy & Obfuscation**: Shannon character entropy of URL strings and percent-encoding detection (`%20`, `%3D`).
  2. **Structural & Length Metrics**: Total URL length, domain length, subdomain length, path length, query length, and directory slash depth.
  3. **Character Ratios & Counts**: Digit count, letter count, digit-to-length ratio, special character count, dot count, hyphen count, and `@` count.
  4. **Domain & Network Heuristics**: Raw IP address detection (`IPv4` / `IPv6`), non-standard port detection (e.g. `:8080`), and URL shortening service identification (e.g., `bit.ly`, `tinyurl.com`).
  5. **Deceptive Patterns & Homographs**: IDN Punycode attack detection (`xn--`), suspicious TLD detection (e.g., `.tk`, `.xyz`, `.top`, `.buzz`, `.sbs`), and credential-harvesting keyword counter (e.g., `login`, `verify`, `account`, `bank`, `wallet`).

### B. Machine Learning Engine (`backend/training/` & `backend/model/`)
- **Algorithm**: Gradient Boosted Decision Trees via **LightGBM** (250 estimators, max depth 12, num leaves 63).
- **Leakage Prevention**: Evaluated using **GroupShuffleSplit on hostname** across 103,006 unique hostnames. ZERO shared hostnames between training and evaluation splits.
- **Threshold Optimization**: Operating threshold tuned on validation data to $0.702$ to drastically curb false positive alarms on benign domains without compromising true positive phishing recall.

### C. FastAPI Service Layer (`backend/api.py`)
- High-concurrency ASGI web service providing:
  - `POST /predict`: Pydantic-validated URL inference returning prediction, risk level, confidence, and timestamp.
  - `GET /history`: Searchable and paginated scan logs.
  - `GET /stats`: Real-time scan counts, classification percentages, and risk distributions.
  - `GET /model/info`: Complete transparency into actual model metrics and confusion matrices.
  - `GET /health`: Uptime and model readiness telemetry.
  - `GET /dashboard`: Static mount serving the React web dashboard.

### D. Chrome Extension (`extension/`)
- Built strictly adhering to **Manifest V3** standards.
- Monitors `chrome.tabs.onUpdated` navigation events.
- Employs per-tab in-memory caching and AbortControllers to prevent duplicate or stale network requests.
- Dynamic threat badge: Crimson `!` badge on phishing detection, emerald `OK` on clean sites.
- 100% innerHTML-free DOM manipulation to ensure zero client-side XSS vulnerabilities.

### E. Web Dashboard (`dashboard/`)
- Built with React 18 and a modern cybersecurity dark theme.
- Features: Live URL scanner, overview stat cards, searchable historical logs, confusion matrix visualization, and feature importance rankings.

