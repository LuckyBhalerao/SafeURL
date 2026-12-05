"""
SafeURL - Intelligent Phishing URL Detection API
Provides production-grade FastAPI endpoints for URL threat analysis,
real-time ML inference, scan history, and model metadata.
"""

import os
import sys
from pathlib import Path
import tempfile
os.environ.setdefault("MPLCONFIGDIR", tempfile.gettempdir())

# Ensure backend directory is in sys.path
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
import joblib
import numpy as np
from pydantic import BaseModel, Field, HttpUrl

from starlette.staticfiles import StaticFiles

from feature_extractor import (
    FEATURE_NAMES,
    extract_feature_dict,
    extract_feature_vector
)
from database import db

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("safeurl-api")

# Directory and artifact resolution
BACKEND_DIR = Path(__file__).resolve().parent
MODEL_PATH = BACKEND_DIR / "phishing_model_final.pkl"
METADATA_PATH = BACKEND_DIR / "model" / "model_metadata.json"
DASHBOARD_DIR = BACKEND_DIR.parent / "dashboard"

# Global state holders for model and metadata
app_state: Dict[str, Any] = {
    "model": None,
    "metadata": {},
    "optimal_threshold": 0.702,
    "model_version": "2.0.0",
    "ready": False
}


def load_artifacts():
    """Loads the model and metadata into app_state."""
    db.init_db()
    if MODEL_PATH.exists():
        try:
            app_state["model"] = joblib.load(MODEL_PATH)
            logger.info("Model loaded successfully into memory.")
        except Exception as e:
            logger.error(f"Failed to load model: {e}")

    if METADATA_PATH.exists():
        try:
            with open(METADATA_PATH, "r") as f:
                app_state["metadata"] = json.load(f)
            app_state["optimal_threshold"] = app_state["metadata"].get("optimal_threshold", 0.702)
            app_state["model_version"] = app_state["metadata"].get("model_version", "2.0.0")
            logger.info(f"Model metadata loaded (version {app_state['model_version']}).")
        except Exception as e:
            logger.error(f"Failed to load metadata: {e}")

    app_state["ready"] = app_state["model"] is not None


# Eagerly load artifacts on import
load_artifacts()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager: ensures artifacts are loaded at startup."""
    if not app_state["ready"]:
        load_artifacts()
    yield
    logger.info("Shutting down SafeURL API.")


app = FastAPI(
    title="SafeURL API",
    description="Intelligent Phishing URL Detection System - Machine Learning Security Service",
    version="2.0.0",
    lifespan=lifespan
)

# CORS middleware configuration
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^(chrome-extension://.*|https://.*\.vercel\.app|https://.*\.onrender\.com|http://(localhost|127\.0\.0\.1)(:\d+)?)$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Pydantic Schemas
class URLRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=3,
        max_length=4096,
        description="The URL to analyze for phishing threats",
        examples=["https://example.com", "http://login-verify-account.top/auth"]
    )
    source: Optional[str] = Field(
        default="dashboard",
        description="Origin of the scan: dashboard or extension"
    )


class PredictionResponse(BaseModel):
    url: str
    prediction: int = Field(..., description="0 for Candidate Legitimate, 1 for Potential Phishing")
    result: str = Field(..., description="Human-readable assessment")
    risk_level: str = Field(..., description="Low, Medium, or High")
    confidence: float = Field(..., description="Confidence score between 0.0 and 1.0")
    phishing_probability: float = Field(..., description="Estimated probability of phishing")
    warning: str = Field(..., description="Safety and liability disclaimer")
    model_version: str
    scan_source: Optional[str] = "dashboard"
    scan_id: Optional[int] = None
    analyzed_at: str


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_name: str
    model_version: str
    features_count: int
    optimal_threshold: float
    timestamp: str


# Helper validation function
def validate_url_syntax(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL cannot be empty."
        )

    # Normalize protocol if absent for parsing
    has_scheme = "://" in url
    url_to_parse = url if has_scheme else "//" + url

    try:
        parsed = urlsplit(url_to_parse)
        if not parsed.hostname:
            raise ValueError("Missing hostname")
        if has_scheme and parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Scheme must be HTTP or HTTPS")
        # Validate port if present
        _ = parsed.port
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid URL structure: {str(e)}. Please provide a valid HTTP or HTTPS URL."
        )

    return url


# API Endpoints
@app.get("/", summary="API Root", tags=["System"])
def root():
    """Returns basic service information."""
    return {
        "service": "SafeURL API",
        "description": "Intelligent Phishing URL Detection Service",
        "version": app_state.get("model_version", "2.0.0"),
        "status": "operational",
        "docs_url": "/docs"
    }


@app.get("/health", response_model=HealthResponse, summary="Health Check", tags=["System"])
def health():
    """Returns real-time service health, model status, and configuration."""
    return {
        "status": "healthy" if app_state["ready"] else "degraded",
        "model_loaded": app_state["ready"],
        "model_name": app_state["metadata"].get("model_name", "LightGBM Classifier"),
        "model_version": app_state.get("model_version", "2.0.0"),
        "features_count": len(FEATURE_NAMES),
        "optimal_threshold": float(app_state["optimal_threshold"]),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.post("/predict", response_model=PredictionResponse, summary="Analyze URL for Phishing", tags=["Detection"])
def predict_url(request: URLRequest):
    """
    Analyzes a target URL using the trained ML model and 30 lexical/structural URL features.
    Saves the scan record to local SQLite history and returns structured threat assessment.
    """
    clean_url = validate_url_syntax(request.url)

    model = app_state.get("model")
    if model is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Detection model is currently unavailable or still initializing."
        )

    # Extract features
    features_vector = extract_feature_vector(clean_url)
    features_dict = extract_feature_dict(clean_url)

    # Model inference
    try:
        import pandas as pd
        X_input = pd.DataFrame([features_vector], columns=FEATURE_NAMES)
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba(X_input)[0]
            phish_prob = float(probs[1])
        else:
            pred_raw = int(model.predict(X_input)[0])
            phish_prob = 1.0 if pred_raw == 1 else 0.0
    except Exception as e:
        logger.error(f"Inference error on {clean_url}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Inference error during feature processing: {str(e)}"
        )

    # Decision threshold applied
    threshold = float(app_state.get("optimal_threshold", 0.702))
    prediction = 1 if phish_prob >= threshold else 0

    # Risk level classification
    if prediction == 1:
        result_text = "Potential phishing URL"
        if phish_prob >= 0.85:
            risk_level = "High"
            confidence = phish_prob
        else:
            risk_level = "Medium"
            confidence = phish_prob
    else:
        result_text = "Candidate legitimate URL"
        legit_prob = 1.0 - phish_prob
        if legit_prob >= 0.85:
            risk_level = "Low"
            confidence = legit_prob
        else:
            risk_level = "Medium"
            confidence = legit_prob

    warning_text = (
        "Experimental machine learning assessment. This prediction does not guarantee website safety "
        "or absolute security. Always exercise caution before submitting credentials or sensitive information."
    )

    analyzed_at = datetime.now(timezone.utc).isoformat()
    model_version = app_state.get("model_version", "2.0.0")
    scan_source = (request.source or "dashboard").lower()
    if scan_source not in ("dashboard", "extension"):
        scan_source = "dashboard"

    # Persist scan to database
    try:
        scan_id = db.save_scan(
            url=clean_url,
            prediction=prediction,
            result=result_text,
            risk_level=risk_level,
            confidence=confidence,
            model_version=model_version,
            scan_source=scan_source,
            features=features_dict,
            created_at=analyzed_at
        )
    except Exception as db_err:
        logger.warning(f"Failed to record scan to database: {db_err}")
        scan_id = None

    return {
        "url": clean_url,
        "prediction": prediction,
        "result": result_text,
        "risk_level": risk_level,
        "confidence": round(float(confidence), 4),
        "phishing_probability": round(float(phish_prob), 4),
        "warning": warning_text,
        "model_version": model_version,
        "scan_source": scan_source,
        "scan_id": scan_id,
        "analyzed_at": analyzed_at
    }


@app.get("/history", summary="Scan History", tags=["History"])
def get_scan_history(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: Optional[str] = Query(None, description="Search by URL substring"),
    risk: Optional[str] = Query(None, description="Filter by risk level (Low, Medium, High)"),
    prediction: Optional[int] = Query(None, description="Filter by prediction (0 or 1)"),
    source: Optional[str] = Query(None, description="Filter by scan source (dashboard or extension)")
):
    """Returns paginated scan history with optional search and filters."""
    lim = limit if isinstance(limit, int) else 50
    off = offset if isinstance(offset, int) else 0
    s_query = search if isinstance(search, str) else None
    r_query = risk if isinstance(risk, str) else None
    p_query = prediction if isinstance(prediction, int) else None
    src_query = source if isinstance(source, str) else None

    return db.get_history(
        limit=lim,
        offset=off,
        search=s_query,
        risk_filter=r_query,
        prediction_filter=p_query,
        source_filter=src_query
    )


@app.get("/history/{scan_id}", summary="Get Scan Details", tags=["History"])
def get_scan_detail(scan_id: int):
    """Retrieves full details and extracted features for a specific scan ID."""
    scan = db.get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan record with ID {scan_id} not found."
        )
    return scan


@app.delete("/history", summary="Clear History", tags=["History"])
def clear_scan_history():
    """Deletes all local scan history records."""
    deleted_count = db.clear_history()
    return {
        "message": "Scan history cleared successfully.",
        "deleted_records": deleted_count
    }


@app.get("/stats", summary="Scan Analytics & Statistics", tags=["Analytics"])
def get_analytics():
    """Returns aggregated real-time metrics and detection statistics from stored scans."""
    return db.get_statistics()


@app.get("/stats/daily", summary="Daily Scan Activity", tags=["Analytics"])
def get_daily_scan_stats(
    days: int = Query(7, ge=1, le=90, description="Number of past days to aggregate")
):
    """Returns actual daily scan counts grouped by date from database records."""
    num_days = days if isinstance(days, int) else 7
    return db.get_daily_stats(days=num_days)


@app.get("/stats/distribution", summary="Prediction & Source Distribution", tags=["Analytics"])
def get_distribution_analytics():
    """Returns actual phishing vs legitimate and source breakdowns from database records."""
    return db.get_distribution_stats()


@app.get("/model/info", summary="Model Metadata & Performance", tags=["Model"])
def get_model_information():
    """Returns complete architecture details, feature names, actual benchmark results, and confusion matrix."""
    return app_state.get("metadata", {
        "model_name": "LightGBM Classifier",
        "model_version": app_state.get("model_version", "2.0.0"),
        "features": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES)
    })


@app.get("/api/extension/download", summary="Download Chrome Extension Package", tags=["Extension"])
@app.get("/download/extension", summary="Download Chrome Extension Package", tags=["Extension"])
def download_chrome_extension():
    """Serves the verified SafeURL-Chrome-Extension.zip package for direct browser installation."""
    root_zip = BACKEND_DIR.parent / "SafeURL-Chrome-Extension.zip"
    dash_zip = DASHBOARD_DIR / "downloads" / "SafeURL-Chrome-Extension.zip"

    target_zip = root_zip if root_zip.exists() else dash_zip
    if not target_zip.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chrome Extension ZIP package is currently not available. Please rebuild the package."
        )

    return FileResponse(
        path=str(target_zip),
        media_type="application/zip",
        filename="SafeURL-Chrome-Extension.zip"
    )


# Mount React Dashboard as static files
if DASHBOARD_DIR.exists():
    app.mount("/dashboard", StaticFiles(directory=str(DASHBOARD_DIR), html=True), name="dashboard")

