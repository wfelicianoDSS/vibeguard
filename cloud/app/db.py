"""
VibeGuard Cloud — SQLite backend for zero-sudo deployment.

Uses aiosqlite (already in Hermes venv) instead of PostgreSQL.
"""
import aiosqlite
import os
import uuid
import json
import hashlib
import hmac
import base64
import time
from datetime import datetime, timezone
from contextlib import asynccontextmanager

DB_PATH = os.environ.get("VIBEGUARD_DB", os.path.expanduser("~/.vibeguard/cloud.db"))
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

async def get_db() -> aiosqlite.Connection:
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA journal_mode=WAL")
    await db.execute("PRAGMA foreign_keys=ON")
    return db

async def init_db():
    db = await get_db()
    await db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            hashed_password TEXT NOT NULL,
            api_key TEXT UNIQUE NOT NULL,
            tier TEXT DEFAULT 'free' NOT NULL,
            stripe_customer_id TEXT UNIQUE,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            files_scanned TEXT NOT NULL,
            findings_count TEXT NOT NULL,
            framework TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        CREATE INDEX IF NOT EXISTS idx_users_api_key ON users(api_key);
        CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
    """)
    await db.commit()
    await db.close()

# --- Simple stdlib auth (no jose/passlib needed) ---

def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
    return base64.b64encode(salt + dk).decode()

def verify_password(password: str, hashed: str) -> bool:
    try:
        decoded = base64.b64decode(hashed)
        salt, stored_dk = decoded[:16], decoded[16:]
        dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
        return hmac.compare_digest(dk, stored_dk)
    except:
        return False

def create_token(user_id: str, secret: str) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b'=').decode()
    exp = int(time.time()) + 3600
    payload = base64.urlsafe_b64encode(json.dumps({"sub": user_id, "exp": exp, "iat": int(time.time())}).encode()).rstrip(b'=').decode()
    sig = hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b'=').decode()
    return f"{header}.{payload}.{sig_b64}"

def verify_token(token: str, secret: str) -> dict | None:
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return None
        header, payload, sig = parts
        expected_sig = base64.urlsafe_b64encode(
            hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
        ).rstrip(b'=').decode()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        # Add padding for base64 decode
        payload += '=' * (4 - len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except:
        return None

def generate_api_key() -> str:
    return f"vg_{uuid.uuid4().hex}"
