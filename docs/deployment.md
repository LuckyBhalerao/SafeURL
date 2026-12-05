# SafeURL – Production Deployment & Architecture Guide

This guide details step-by-step instructions for deploying the **SafeURL Intelligent Phishing URL Detection System** into production environments.

SafeURL is architected for dual-mode deployment:
1. **Full-Stack Monolith (Recommended)**: FastAPI serves the REST API, Machine Learning inference pipeline, WebSocket/telemetry endpoints, and the React static dashboard directly from a single service (e.g. Render, Railway, AWS Cloud Run, or Docker).
2. **Decoupled Architecture**: FastAPI backend deployed on Render/Railway with a managed PostgreSQL database, and the React Dashboard deployed on Vercel/Netlify.

---

## 1. Architecture Summary

| Component | Technology | Local Environment | Production Environment |
|---|---|---|---|
| **API Server** | FastAPI, Uvicorn, Starlette | `127.0.0.1:8001` | Cloud Web Service (`0.0.0.0:$PORT`) |
| **ML Inference** | LightGBM, Scikit-learn, NumPy | In-memory `model_metadata.json` | In-memory container (`v2.0.0`) |
| **Database** | Dual-Engine SQL Handler | SQLite (`scans.db`) | Managed PostgreSQL (`DATABASE_URL`) |
| **Web Dashboard** | React 18, Modern CSS3 | Local Static Server (`/dashboard`) | Vercel CDN or FastAPI Mount (`/dashboard`) |
| **Browser Extension** | Manifest V3 (Chrome, Edge, Brave) | Unpacked Extension | Packed `.zip` sideloading or Web Store |

---

## 2. Option A: Turnkey Deployment on Render (Recommended)

Render provides free and affordable Python web services and managed PostgreSQL databases. The project includes a turnkey `render.yaml` Blueprint file.

### Automated Blueprint Deployment

1. Push your SafeURL repository to GitHub:
   ```bash
   git init
   git add .
   git commit -m "SafeURL initial production release v2.1.0"
   git remote add origin https://github.com/<your-username>/SafeURL.git
   git push -u origin main
   ```
2. Log in to [Render Dashboard](https://dashboard.render.com/).
3. Click **"New"** → **"Blueprint"**.
4. Connect your GitHub repository `SafeURL`.
5. Render will automatically detect `render.yaml` and provision:
   - **`safeurl-db`**: A managed PostgreSQL database instance.
   - **`safeurl-api`**: A Python Web Service running Uvicorn on `$PORT`.
6. Click **"Apply"**. Render will build the environment, run migrations, and assign you a live HTTPS URL (e.g. `https://safeurl-api.onrender.com`).

### Manual Web Service Setup (Alternative)

If you prefer configuring services manually in Render:
1. Create a **PostgreSQL Database** in Render:
   - Name: `safeurl-db`
   - Plan: Free
   - Copy the internal connection string: `postgresql://safeurl_admin:...@dpg-...-a/safeurl`
2. Create a **Web Service**:
   - Runtime: `Python 3`
   - Build Command: `pip install --upgrade pip && pip install -r requirements.txt`
   - Start Command: `uvicorn backend.api:app --host 0.0.0.0 --port $PORT`
   - Environment Variables:
     - `PYTHON_VERSION`: `3.11.9`
     - `DATABASE_URL`: `<paste your postgres connection string>`
     - `ALLOWED_ORIGINS`: `https://safeurl-api.onrender.com,https://safeurl.vercel.app`
     - `LOG_LEVEL`: `INFO`
3. Click **Deploy**.

---

## 3. Option B: Frontend on Vercel + Backend on Render

If you wish to deploy the frontend separately on Vercel:

1. Install Vercel CLI or connect your repository on [Vercel Dashboard](https://vercel.com/):
   ```bash
   npm i -g vercel
   vercel
   ```
2. When prompted:
   - Link to existing project: No
   - Project name: `safeurl-dashboard`
   - Root directory: `./` (or select `dashboard`)
3. Vercel will read `vercel.json` from the repository and deploy the static dashboard to a global CDN (e.g., `https://safeurl.vercel.app`).
4. Update `ALLOWED_ORIGINS` in your backend Render environment to include your Vercel domain.

---

## 4. Option C: Docker Container Deployment

SafeURL includes a production-ready, security-hardened `Dockerfile` utilizing a non-root user and minimal system dependencies (`python:3.11-slim` with `libgomp1` for LightGBM).

### Build & Run Locally
```bash
# Build the container
docker build -t safeurl:latest .

# Run the container with local port mapping
docker run -d -p 8001:8001 \
  -e PORT=8001 \
  -e DATABASE_URL="postgresql://user:pass@host:5432/safeurl" \
  --name safeurl-app \
  safeurl:latest

# Check container health status
docker inspect --format='{{json .State.Health.Status}}' safeurl-app
```

### Deploy to AWS ECS / Google Cloud Run / DigitalOcean
```bash
# Tag for Google Artifact Registry or AWS ECR
docker tag safeurl:latest gcr.io/<PROJECT_ID>/safeurl:latest
docker push gcr.io/<PROJECT_ID>/safeurl:latest

# Deploy with Cloud Run
gcloud run deploy safeurl \
  --image gcr.io/<PROJECT_ID>/safeurl:latest \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars DATABASE_URL="..."
```

---

## 5. Chrome Extension Production Configuration

The Chrome Extension (`v2.1.0`) is pre-configured with dynamic host permissions for both local testing and cloud production.

### Extension Permissions (`manifest.json`)
```json
"permissions": [
  "activeTab",
  "storage"
],
"host_permissions": [
  "http://localhost:8001/*",
  "http://127.0.0.1:8001/*",
  "https://*.onrender.com/*",
  "https://*.vercel.app/*"
]
```
> **Privacy Advantage**: Because `tabs` is omitted, users will NOT see the scary Chrome installation warning *"This extension can read your browsing history"*. `activeTab` only provides temporary access to inspect the URL when the user explicitly clicks the shield popup.

### Pointing Extension to Your Production Backend
By default, the extension checks local storage for a custom API endpoint.
- In the extension popup or options, users can specify their cloud backend URL:
  `https://your-safeurl-instance.onrender.com`
- Alternatively, modify the default constant in `extension/background.js`:
  ```javascript
  const DEFAULT_API_BASE = "https://safeurl-api.onrender.com";
  ```
- Re-run `python backend/package_extension.py` to regenerate `SafeURL-Chrome-Extension.zip`.

---

## 6. Database Migrations & Persistence

The backend database layer (`backend/database/db.py`) automatically initializes itself on startup:
1. Detects `DATABASE_URL`:
   - If `DATABASE_URL` starts with `postgres://` or `postgresql://`, it initializes a connection pool using `psycopg2`.
   - If unset, it seamlessly falls back to local SQLite at `backend/database/scans.db`.
2. Tables Created Automatically:
   - `scans`: Primary telemetry store with columns `id`, `url`, `prediction`, `risk_level`, `confidence`, `features_json`, `created_at`, `scan_source`.
3. Auto-Migration:
   - Automatically executes `ALTER TABLE scans ADD COLUMN scan_source TEXT DEFAULT 'dashboard'` if missing from legacy databases.
4. Deduplication:
   - Prevents duplicate entries within 3 seconds for identical URLs.

---

## 7. Production Verification Checklist

Run these commands to verify that your deployment is functioning properly:

```bash
# 1. API Health Check
curl -s https://<YOUR_DOMAIN>/health | jq .
# Expected: {"status": "online", "model_version": "2.0.0", "database": "connected"}

# 2. Live Prediction Test
curl -s -X POST https://<YOUR_DOMAIN>/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "https://paypal-account-security-update.xyz/login.php", "source": "dashboard"}' | jq .
# Expected: prediction=1, risk_level="High"

# 3. Extension ZIP Download
curl -I https://<YOUR_DOMAIN>/api/extension/download
# Expected: HTTP/1.1 200 OK, Content-Type: application/zip

# 4. Daily Analytics Endpoint
curl -s https://<YOUR_DOMAIN>/stats/daily?days=7 | jq .

# 5. Interactive Dashboard
# Open https://<YOUR_DOMAIN>/dashboard in your browser.
```
