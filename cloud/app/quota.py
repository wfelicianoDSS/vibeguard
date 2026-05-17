"""
VibeGuard Quota System — Anti-abuse for Pro tier

Pro tier limits:
  - 200 scans/month (rolling 30-day window)
  - 20 scans/day
  - 10 second cooldown between scans
  - Per-scan token budget (enforced at AI layer)

All state in SQLite via stdlib sqlite3 (no extra deps).
"""

import os
import time
import sqlite3


# ─── Config ───────────────────────────────────────

PRO_MONTHLY_LIMIT = 200
PRO_DAILY_LIMIT = 20
COOLDOWN_SECONDS = 10
FREE_DAILY_LIMIT = 5


def _db_path():
    return os.environ.get("VIBEGUARD_DB", os.path.expanduser("~/.vibeguard/cloud.db"))


def _get_db():
    db = sqlite3.connect(_db_path())
    db.row_factory = sqlite3.Row
    return db


# ─── SQL schema (idempotent) ──────────────────────

def ensure_quota_tables():
    db = _get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS quota_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL,
            timestamp REAL NOT NULL,
            scan_id TEXT,
            tier TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE INDEX IF NOT EXISTS idx_quota_user_timestamp
        ON quota_log(user_id, timestamp);
    """)
    db.commit()
    db.close()


# ─── Core checks ──────────────────────────────────

def check_quotas(user_id: str, tier: str) -> dict:
    """
    Check all quota constraints. Returns:
      {"allowed": True, "usage": {...}}
      {"allowed": False, "reason": "...", "retry_after": seconds}
    """
    ensure_quota_tables()
    db = _get_db()
    now = time.time()

    limits = {
        "monthly": PRO_MONTHLY_LIMIT if tier == "pro" else 0,
        "daily": PRO_DAILY_LIMIT if tier == "pro" else FREE_DAILY_LIMIT,
        "cooldown": COOLDOWN_SECONDS,
    }

    # 1. Cooldown check (10s between scans)
    row = db.execute(
        "SELECT MAX(timestamp) as last FROM quota_log WHERE user_id = ?",
        (user_id,)
    ).fetchone()

    if row and row["last"]:
        elapsed = now - row["last"]
        if elapsed < COOLDOWN_SECONDS:
            db.close()
            return {
                "allowed": False,
                "reason": f"Rate limit: wait {COOLDOWN_SECONDS - elapsed:.0f}s between scans",
                "retry_after": COOLDOWN_SECONDS - elapsed,
                "limit": "cooldown",
            }

    # 2. Daily limit
    day_ago = now - 86400
    row = db.execute(
        "SELECT COUNT(*) as cnt FROM quota_log WHERE user_id = ? AND timestamp > ?",
        (user_id, day_ago)
    ).fetchone()
    daily_count = row["cnt"]

    if daily_count >= limits["daily"]:
        row = db.execute(
            "SELECT MIN(timestamp) as earliest FROM quota_log WHERE user_id = ? AND timestamp > ?",
            (user_id, day_ago)
        ).fetchone()
        retry = (row["earliest"] + 86400) - now if row and row["earliest"] else 3600
        db.close()
        return {
            "allowed": False,
            "reason": f"Daily limit reached ({daily_count}/{limits['daily']} scans today)",
            "retry_after": max(retry, 60),
            "limit": "daily",
            "usage": {"daily": daily_count, "limit": limits["daily"]},
        }

    # 3. Monthly limit (30-day rolling)
    month_ago = now - (30 * 86400)
    row = db.execute(
        "SELECT COUNT(*) as cnt FROM quota_log WHERE user_id = ? AND timestamp > ?",
        (user_id, month_ago)
    ).fetchone()
    monthly_count = row["cnt"]

    if monthly_count >= limits["monthly"] and tier == "pro":
        row = db.execute(
            "SELECT MIN(timestamp) as earliest FROM quota_log WHERE user_id = ? AND timestamp > ?",
            (user_id, month_ago)
        ).fetchone()
        retry = (row["earliest"] + (30 * 86400)) - now if row and row["earliest"] else 86400
        db.close()
        return {
            "allowed": False,
            "reason": f"Monthly limit reached ({monthly_count}/{limits['monthly']} scans this month)",
            "retry_after": max(retry, 3600),
            "limit": "monthly",
            "usage": {"monthly": monthly_count, "limit": limits["monthly"]},
        }

    db.close()
    return {
        "allowed": True,
        "usage": {
            "daily": daily_count,
            "daily_limit": limits["daily"],
            "monthly": monthly_count,
            "monthly_limit": limits["monthly"],
        },
    }


def record_scan(user_id: str, scan_id: str, tier: str):
    """Log a successful scan for quota tracking."""
    ensure_quota_tables()
    db = _get_db()
    db.execute(
        "INSERT INTO quota_log (user_id, timestamp, scan_id, tier) VALUES (?, ?, ?, ?)",
        (user_id, time.time(), scan_id, tier)
    )
    db.commit()
    db.close()


def get_usage(user_id: str) -> dict:
    """Get current usage stats."""
    ensure_quota_tables()
    db = _get_db()
    now = time.time()
    day_ago = now - 86400
    month_ago = now - (30 * 86400)

    daily = db.execute(
        "SELECT COUNT(*) as cnt FROM quota_log WHERE user_id = ? AND timestamp > ?",
        (user_id, day_ago)
    ).fetchone()["cnt"]

    monthly = db.execute(
        "SELECT COUNT(*) as cnt FROM quota_log WHERE user_id = ? AND timestamp > ?",
        (user_id, month_ago)
    ).fetchone()["cnt"]

    row = db.execute(
        "SELECT MAX(timestamp) as last FROM quota_log WHERE user_id = ?",
        (user_id,)
    ).fetchone()
    last_scan = row["last"] if row else None

    db.close()

    result = {
        "daily": daily,
        "daily_limit": PRO_DAILY_LIMIT,
        "monthly": monthly,
        "monthly_limit": PRO_MONTHLY_LIMIT,
        "cooldown_seconds": COOLDOWN_SECONDS,
    }

    if last_scan:
        elapsed = now - last_scan
        result["last_scan_seconds_ago"] = elapsed
        result["ready"] = elapsed >= COOLDOWN_SECONDS
        result["retry_after"] = max(COOLDOWN_SECONDS - elapsed, 0)
    else:
        result["ready"] = True

    return result
