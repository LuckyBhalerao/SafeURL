"""
SafeURL - Production Database Layer (Dual SQLite / PostgreSQL Support)
Manages persistent storage of URL scan results, history queries,
filtering, real-time analytics, and automatic schema migrations.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional

# Determine database engine from environment
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
IS_POSTGRES = DATABASE_URL.startswith("postgres://") or DATABASE_URL.startswith("postgresql://")

# Normalize postgres:// to postgresql:// if needed for newer drivers
if IS_POSTGRES and DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]

SQLITE_PATH = Path(__file__).resolve().parent / "scans.db"


@contextmanager
def get_db_cursor():
    """
    Context manager that yields a cursor and connection.
    Supports PostgreSQL if DATABASE_URL is configured; otherwise defaults to SQLite.
    """
    if IS_POSTGRES:
        try:
            import psycopg2
            from psycopg2.extras import RealDictCursor
            conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
            cursor = conn.cursor()
            try:
                yield cursor, conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                cursor.close()
                conn.close()
        except ImportError:
            # Fallback to SQLite if psycopg2 is missing
            conn = sqlite3.connect(str(SQLITE_PATH))
            conn.row_factory = sqlite3.Row
            try:
                cursor = conn.cursor()
                yield cursor, conn
                conn.commit()
            finally:
                conn.close()
    else:
        conn = sqlite3.connect(str(SQLITE_PATH))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            yield cursor, conn
            conn.commit()
        finally:
            conn.close()


def init_db():
    """Initializes schema and runs safe migrations without data loss."""
    with get_db_cursor() as (cursor, conn):
        if IS_POSTGRES:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id SERIAL PRIMARY KEY,
                    url TEXT NOT NULL,
                    prediction INTEGER NOT NULL,
                    result TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    model_version TEXT NOT NULL,
                    scan_source TEXT NOT NULL DEFAULT 'dashboard',
                    features TEXT,
                    created_at TEXT NOT NULL
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_created_at ON scan_history(created_at DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_prediction ON scan_history(prediction);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_risk ON scan_history(risk_level);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_source ON scan_history(scan_source);")
        else:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    prediction INTEGER NOT NULL,
                    result TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    model_version TEXT NOT NULL,
                    scan_source TEXT NOT NULL DEFAULT 'dashboard',
                    features TEXT,
                    created_at TEXT NOT NULL
                );
            """)
            # Migration check: Ensure scan_source column exists in existing SQLite DBs
            cursor.execute("PRAGMA table_info(scan_history);")
            cols = [row["name"] if isinstance(row, dict) or hasattr(row, "keys") else row[1] for row in cursor.fetchall()]
            if "scan_source" not in cols:
                cursor.execute("ALTER TABLE scan_history ADD COLUMN scan_source TEXT NOT NULL DEFAULT 'dashboard';")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_created_at ON scan_history(created_at DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_prediction ON scan_history(prediction);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_level ON scan_history(risk_level);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_source ON scan_history(scan_source);")


def save_scan(
    url: str,
    prediction: int,
    result: str,
    risk_level: str,
    confidence: float,
    model_version: str,
    scan_source: str = "dashboard",
    features: Optional[Dict[str, Any]] = None,
    created_at: Optional[str] = None
) -> int:
    """
    Inserts a scan record into the database.
    Includes deduplication to prevent accidental double-submits within 3 seconds.
    """
    if created_at is None:
        created_at = datetime.now(timezone.utc).isoformat()

    clean_source = scan_source.lower() if scan_source in ("dashboard", "extension") else "dashboard"
    features_json = json.dumps(features) if features else None

    # Deduplication check: Recent identical scan within 3 seconds
    recent_threshold = (datetime.now(timezone.utc) - timedelta(seconds=3)).isoformat()

    with get_db_cursor() as (cursor, conn):
        if IS_POSTGRES:
            cursor.execute("""
                SELECT id FROM scan_history
                WHERE url = %s AND prediction = %s AND scan_source = %s AND created_at >= %s
                ORDER BY id DESC LIMIT 1;
            """, (url, prediction, clean_source, recent_threshold))
            existing = cursor.fetchone()
            if existing:
                return existing["id"] if isinstance(existing, dict) else existing[0]

            cursor.execute("""
                INSERT INTO scan_history (
                    url, prediction, result, risk_level, confidence, model_version, scan_source, features, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id;
            """, (
                url, prediction, result, risk_level, round(float(confidence), 4),
                model_version, clean_source, features_json, created_at
            ))
            return cursor.fetchone()["id"]
        else:
            cursor.execute("""
                SELECT id FROM scan_history
                WHERE url = ? AND prediction = ? AND scan_source = ? AND created_at >= ?
                ORDER BY id DESC LIMIT 1;
            """, (url, prediction, clean_source, recent_threshold))
            existing = cursor.fetchone()
            if existing:
                return existing["id"]

            cursor.execute("""
                INSERT INTO scan_history (
                    url, prediction, result, risk_level, confidence, model_version, scan_source, features, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                url, prediction, result, risk_level, round(float(confidence), 4),
                model_version, clean_source, features_json, created_at
            ))
            return cursor.lastrowid


def get_history(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    risk_filter: Optional[str] = None,
    prediction_filter: Optional[int] = None,
    source_filter: Optional[str] = None
) -> Dict[str, Any]:
    """Retrieves paginated scan history with filtering by search, risk, prediction, and source."""
    with get_db_cursor() as (cursor, conn):
        query = "SELECT id, url, prediction, result, risk_level, confidence, model_version, scan_source, created_at FROM scan_history WHERE 1=1"
        count_query = "SELECT COUNT(*) FROM scan_history WHERE 1=1"
        params: List[Any] = []

        param_marker = "%s" if IS_POSTGRES else "?"

        if isinstance(search, str) and search.strip():
            query += f" AND url LIKE {param_marker}"
            count_query += f" AND url LIKE {param_marker}"
            params.append(f"%{search.strip()}%")

        if isinstance(risk_filter, str) and risk_filter.strip().lower() != "all":
            query += f" AND LOWER(risk_level) = {param_marker}"
            count_query += f" AND LOWER(risk_level) = {param_marker}"
            params.append(risk_filter.strip().lower())

        if isinstance(prediction_filter, int):
            query += f" AND prediction = {param_marker}"
            count_query += f" AND prediction = {param_marker}"
            params.append(prediction_filter)

        if isinstance(source_filter, str) and source_filter.strip().lower() != "all":
            query += f" AND LOWER(scan_source) = {param_marker}"
            count_query += f" AND LOWER(scan_source) = {param_marker}"
            params.append(source_filter.strip().lower())

        cursor.execute(count_query, params)
        total_row = cursor.fetchone()
        total = total_row[0] if not isinstance(total_row, dict) else list(total_row.values())[0]

        query += f" ORDER BY id DESC LIMIT {param_marker} OFFSET {param_marker}"
        exec_params = list(params) + [int(limit), int(offset)]
        cursor.execute(query, exec_params)
        rows = [dict(row) for row in cursor.fetchall()]

        return {
            "total": total,
            "limit": int(limit),
            "offset": int(offset),
            "items": rows
        }


def get_scan_by_id(scan_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves full details of a specific scan including feature map."""
    param_marker = "%s" if IS_POSTGRES else "?"
    with get_db_cursor() as (cursor, conn):
        cursor.execute(f"SELECT * FROM scan_history WHERE id = {param_marker}", (int(scan_id),))
        row = cursor.fetchone()
        if not row:
            return None
        data = dict(row)
        if data.get("features"):
            try:
                data["features"] = json.loads(data["features"])
            except Exception:
                pass
        return data


def clear_history() -> int:
    """Deletes all scan records. Returns count of deleted records."""
    with get_db_cursor() as (cursor, conn):
        cursor.execute("DELETE FROM scan_history;")
        return cursor.rowcount


def get_statistics() -> Dict[str, Any]:
    """Computes real-time scan analytics from actual database records."""
    now_utc = datetime.now(timezone.utc)
    today_start = now_utc.strftime("%Y-%m-%d") + "T00:00:00"
    week_ago = (now_utc - timedelta(days=7)).isoformat()

    param_marker = "%s" if IS_POSTGRES else "?"

    with get_db_cursor() as (cursor, conn):
        # Total
        cursor.execute("SELECT COUNT(*) FROM scan_history;")
        row = cursor.fetchone()
        total_scans = row[0] if not isinstance(row, dict) else list(row.values())[0]

        # Phishing vs Legitimate
        cursor.execute("SELECT COUNT(*) FROM scan_history WHERE prediction = 1;")
        row = cursor.fetchone()
        phishing_count = row[0] if not isinstance(row, dict) else list(row.values())[0]

        cursor.execute("SELECT COUNT(*) FROM scan_history WHERE prediction = 0;")
        row = cursor.fetchone()
        legitimate_count = row[0] if not isinstance(row, dict) else list(row.values())[0]

        # Today's scans
        cursor.execute(f"SELECT COUNT(*) FROM scan_history WHERE created_at >= {param_marker};", (today_start,))
        row = cursor.fetchone()
        today_scans = row[0] if not isinstance(row, dict) else list(row.values())[0]

        # Weekly scans
        cursor.execute(f"SELECT COUNT(*) FROM scan_history WHERE created_at >= {param_marker};", (week_ago,))
        row = cursor.fetchone()
        weekly_scans = row[0] if not isinstance(row, dict) else list(row.values())[0]

        # Risk distribution
        cursor.execute("SELECT risk_level, COUNT(*) FROM scan_history GROUP BY risk_level;")
        risk_dist = {}
        for r in cursor.fetchall():
            k = r["risk_level"] if isinstance(r, dict) else r[0]
            v = r["count"] if isinstance(r, dict) and "count" in r else (r[1] if not isinstance(r, dict) else list(r.values())[1])
            risk_dist[k] = v

        # Source distribution
        cursor.execute("SELECT scan_source, COUNT(*) FROM scan_history GROUP BY scan_source;")
        source_dist = {}
        for r in cursor.fetchall():
            k = r["scan_source"] if isinstance(r, dict) else r[0]
            v = r["count"] if isinstance(r, dict) and "count" in r else (r[1] if not isinstance(r, dict) else list(r.values())[1])
            source_dist[k or "dashboard"] = v

        # Recent 5 scans
        cursor.execute("""
            SELECT id, url, prediction, result, risk_level, confidence, scan_source, created_at
            FROM scan_history
            ORDER BY id DESC LIMIT 5;
        """)
        recent_scans = [dict(r) for r in cursor.fetchall()]

        return {
            "total_scans": total_scans,
            "phishing_count": phishing_count,
            "legitimate_count": legitimate_count,
            "today_scans": today_scans,
            "weekly_scans": weekly_scans,
            "phishing_percentage": round((phishing_count / total_scans * 100), 1) if total_scans > 0 else 0.0,
            "legitimate_percentage": round((legitimate_count / total_scans * 100), 1) if total_scans > 0 else 0.0,
            "risk_distribution": {
                "Low": risk_dist.get("Low", 0),
                "Medium": risk_dist.get("Medium", 0),
                "High": risk_dist.get("High", 0)
            },
            "source_distribution": {
                "dashboard": source_dist.get("dashboard", 0),
                "extension": source_dist.get("extension", 0)
            },
            "recent_scans": recent_scans
        }


def get_daily_stats(days: int = 7) -> List[Dict[str, Any]]:
    """
    Returns actual daily scan counts grouped by date for the last N days.
    Provides data directly from database records for real-time activity charts.
    """
    param_marker = "%s" if IS_POSTGRES else "?"
    since_date = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d") + "T00:00:00"

    with get_db_cursor() as (cursor, conn):
        if IS_POSTGRES:
            cursor.execute(f"""
                SELECT SUBSTRING(created_at FROM 1 FOR 10) AS day,
                       COUNT(*) AS total,
                       SUM(CASE WHEN prediction = 1 THEN 1 ELSE 0 END) AS phishing,
                       SUM(CASE WHEN prediction = 0 THEN 1 ELSE 0 END) AS legitimate
                FROM scan_history
                WHERE created_at >= {param_marker}
                GROUP BY day
                ORDER BY day ASC;
            """, (since_date,))
        else:
            cursor.execute(f"""
                SELECT substr(created_at, 1, 10) AS day,
                       COUNT(*) AS total,
                       SUM(CASE WHEN prediction = 1 THEN 1 ELSE 0 END) AS phishing,
                       SUM(CASE WHEN prediction = 0 THEN 1 ELSE 0 END) AS legitimate
                FROM scan_history
                WHERE created_at >= {param_marker}
                GROUP BY day
                ORDER BY day ASC;
            """, (since_date,))

        rows = cursor.fetchall()
        result = []
        for r in rows:
            if isinstance(r, dict):
                result.append({
                    "date": r["day"],
                    "total": int(r["total"] or 0),
                    "phishing": int(r["phishing"] or 0),
                    "legitimate": int(r["legitimate"] or 0)
                })
            else:
                result.append({
                    "date": r[0],
                    "total": int(r[1] or 0),
                    "phishing": int(r[2] or 0),
                    "legitimate": int(r[3] or 0)
                })
        return result


def get_distribution_stats() -> Dict[str, Any]:
    """Returns actual prediction and source breakdown from database records."""
    stats = get_statistics()
    return {
        "total_scans": stats["total_scans"],
        "phishing_count": stats["phishing_count"],
        "legitimate_count": stats["legitimate_count"],
        "phishing_percentage": stats["phishing_percentage"],
        "legitimate_percentage": stats["legitimate_percentage"],
        "risk_distribution": stats["risk_distribution"],
        "source_distribution": stats["source_distribution"]
    }


# Automatically ensure table creation and migration on import
init_db()
