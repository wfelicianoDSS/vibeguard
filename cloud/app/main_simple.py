"""
VibeGuard Cloud API — deployable with zero sudo, SQLite backend, stdlib auth.
"""
import os as _os

# Load .env file early so ANTHROPIC_API_KEY is available
_ENV_PATH = _os.path.expanduser("~/.vibeguard/.env")
if _os.path.exists(_ENV_PATH):
    with open(_ENV_PATH) as _f:
        for _line in _f:
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _key, _, _val = _line.partition("=")
                _val = _val.strip().strip('"').strip("'")
                _os.environ.setdefault(_key.strip(), _val)

import json
import time
import uuid as _uuid
import httpx
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Request, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from contextlib import asynccontextmanager
from .db import (
    get_db, init_db, hash_password, verify_password,
    create_token, verify_token, generate_api_key,
)

JWT_SECRET = __import__('os').environ.get("VIBEGUARD_JWT_SECRET", "dev-secret-" + __import__('os').urandom(8).hex())
bearer = HTTPBearer(auto_error=False)

# === AI Scanner ===

CLOUD_RULES = [
    "JWT_CLAIM_TRUST", "IDOR_VECTOR", "AUTH_BYPASS_CHAIN",
    "AI_HALLUCINATED_API", "MISSING_AUTH_CHECK", "BROKEN_ACCESS_CONTROL",
    "PRIVILEGE_ESCALATION", "TOKEN_LEAK_IN_LOG", "MASS_ASSIGNMENT",
    "BUSINESS_LOGIC_BYPASS", "SESSION_FIXATION", "CLIENT_SIDE_AUTH_ONLY",
    "INSECURE_FILE_UPLOAD", "RACE_CONDITION", "INSECURE_DIRECT_OBJECT_REF",
]

SYSTEM_PROMPT = """You are VibeGuard, a security auditor for AI-generated code.

Analyze the provided code for:
- Auth logic flaws (JWT claims trusted from client, session validation, role escalation)
- Business logic vulns (race conditions, IDOR, mass assignment)
- AI hallucination (non-existent APIs, wrong params, deprecated methods)
- Multi-file vuln chains
- Token/session leaks in logs

Return ONLY a JSON array of findings. Each finding:
{"rule_id": "...", "severity": "critical|high|medium|low", "file": "...", "line": N, "description": "...", "evidence": "...", "patch": "..."}

Approved rule IDs: """ + ", ".join(CLOUD_RULES) + "\n\nIf code is secure, return []."

async def run_ai_scan(files: list[dict], framework: str) -> list[dict]:
    if not files:
        return []

    # Build context
    parts = []
    for f in files[:20]:  # Limit files
        content = f.get("content", "")[:2000]
        parts.append(f"FILE: {f['path']}\n```\n{content}\n```")
    context = "\n\n".join(parts)

    api_key = __import__('os').environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        return []

    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": "claude-sonnet-4-6",
                    "max_tokens": 4096,
                    "system": SYSTEM_PROMPT,
                    "messages": [{"role": "user", "content": f"Audit:\n\n{context}\n\nReturn ONLY a JSON array."}],
                },
            )
            data = resp.json()
            text = data["content"][0]["text"]

            # Parse JSON from response
            text = text.strip()
            for prefix in ["```json", "```"]:
                if text.startswith(prefix):
                    text = text[len(prefix):]
            if text.endswith("```"):
                text = text[:-3]
            findings = json.loads(text.strip())
            if isinstance(findings, list):
                return [f for f in findings if isinstance(f, dict) and f.get("rule_id") in CLOUD_RULES]
    except Exception:
        pass
    return []


# === Auth dependencies ===

async def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if credentials is None:
        raise HTTPException(status_code=401, detail="Authentication required")

    token = credentials.credentials
    db = await get_db()

    # API key
    if token.startswith("vg_"):
        cursor = await db.execute("SELECT * FROM users WHERE api_key = ?", (token,))
        row = await cursor.fetchone()
        await db.close()
        if row:
            return dict(row)
        raise HTTPException(status_code=401, detail="Invalid API key")

    # JWT
    payload = verify_token(token, JWT_SECRET)
    if payload:
        user_id = payload.get("sub")
        cursor = await db.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = await cursor.fetchone()
        await db.close()
        if row:
            return dict(row)

    await db.close()
    raise HTTPException(status_code=401, detail="Invalid token")

def require_pro(user: dict):
    if user.get("tier") != "pro":
        raise HTTPException(status_code=402, detail="Pro tier required. $12/mo or $99/yr.")


# === Quota system ===

PRO_LIMITS = {
    "scans_per_month": 200,
    "scans_per_day": 20,
    "min_seconds_between_scans": 10,
    "max_input_tokens": 15000,
    "max_files_per_scan": 20,
}

async def check_quota(user_id: str) -> dict:
    """Check remaining quotas. Returns {ok: bool, ...}."""
    db = await get_db()

    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat()
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()

    # Monthly scans
    cursor = await db.execute(
        "SELECT COUNT(*) as c FROM scans WHERE user_id = ? AND created_at >= ?",
        (user_id, month_start)
    )
    month_row = await cursor.fetchone()
    monthly_used = month_row["c"] if month_row else 0

    # Daily scans
    cursor = await db.execute(
        "SELECT COUNT(*) as c FROM scans WHERE user_id = ? AND created_at >= ?",
        (user_id, day_start)
    )
    day_row = await cursor.fetchone()
    daily_used = day_row["c"] if day_row else 0

    # Last scan time
    cursor = await db.execute(
        "SELECT created_at FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 1",
        (user_id,)
    )
    last_row = await cursor.fetchone()

    await db.close()

    result = {
        "ok": True,
        "scans_used_month": monthly_used,
        "scans_limit_month": PRO_LIMITS["scans_per_month"],
        "scans_used_today": daily_used,
        "scans_limit_day": PRO_LIMITS["scans_per_day"],
        "remaining_month": max(0, PRO_LIMITS["scans_per_month"] - monthly_used),
        "remaining_today": max(0, PRO_LIMITS["scans_per_day"] - daily_used),
    }

    if monthly_used >= PRO_LIMITS["scans_per_month"]:
        result["ok"] = False
        result["error"] = f"Monthly limit reached ({monthly_used}/{PRO_LIMITS['scans_per_month']}). Resets next month."
        return result

    if daily_used >= PRO_LIMITS["scans_per_day"]:
        result["ok"] = False
        result["error"] = f"Daily limit reached ({daily_used}/{PRO_LIMITS['scans_per_day']}). Resets tomorrow."
        return result

    if last_row:
        last_time_str = last_row["created_at"]
        try:
            last_time = datetime.fromisoformat(last_time_str)
            elapsed = (now - last_time).total_seconds()
            if elapsed < PRO_LIMITS["min_seconds_between_scans"]:
                wait = int(PRO_LIMITS["min_seconds_between_scans"] - elapsed)
                result["ok"] = False
                result["error"] = f"Rate limit: please wait {wait}s between scans."
                return result
        except ValueError:
            pass

    return result

class RegisterRequest(BaseModel):
    email: str  # validated in route
    password: str

class LoginRequest(BaseModel):
    email: str
    password: str

class ScanFile(BaseModel):
    path: str
    content: str
    language: str | None = None

class ScanRequest(BaseModel):
    files: list[ScanFile]
    framework: str = "auto"


# === App ===

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield

app = FastAPI(title="VibeGuard Cloud", version="0.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


class _BillingSignupRequest(BaseModel):
    email: str
    password: str
    plan: str = "monthly"

@app.post("/billing/signup", status_code=201)
async def billing_signup(req: _BillingSignupRequest):
    """CLI-first signup: creates account + returns API key immediately."""
    db = await get_db()
    cursor = await db.execute("SELECT id FROM users WHERE email = ?", (req.email,))
    if await cursor.fetchone():
        await db.close()
        raise HTTPException(status_code=409, detail="Email already registered")

    user_id = str(_uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    api_key = generate_api_key()

    await db.execute(
        "INSERT INTO users (id, email, hashed_password, api_key, tier, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, req.email, hash_password(req.password), api_key, "free", now, now),
    )
    await db.commit()
    await db.close()

    return {"api_key": api_key, "checkout_url": "", "tier": "free"}

@app.get("/")
@app.get("/index.html")
async def landing_page():
    """Serve the VibeGuard landing page."""
    import os
    page_path = os.path.expanduser("~/Documents/DEV/vibeguard/landing/index.html")
    from fastapi.responses import FileResponse
    return FileResponse(page_path)

@app.get("/health")
async def health():
    return {"status": "ok", "version": "0.1.0", "service": "vibeguard-cloud"}


@app.post("/auth/register", status_code=201)
async def register(req: RegisterRequest):
    db = await get_db()
    # Check existing
    cursor = await db.execute("SELECT id FROM users WHERE email = ?", (req.email,))
    if await cursor.fetchone():
        await db.close()
        raise HTTPException(status_code=409, detail="Email already registered")

    user_id = str(_uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    api_key = generate_api_key()

    await db.execute(
        "INSERT INTO users (id, email, hashed_password, api_key, tier, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, req.email, hash_password(req.password), api_key, "free", now, now),
    )
    await db.commit()
    await db.close()

    token = create_token(user_id, JWT_SECRET)
    return {"access_token": token, "token_type": "bearer", "api_key": api_key, "tier": "free"}


@app.post("/auth/login")
async def login(req: LoginRequest):
    db = await get_db()
    cursor = await db.execute("SELECT * FROM users WHERE email = ?", (req.email,))
    row = await cursor.fetchone()

    if not row or not verify_password(req.password, row["hashed_password"]):
        await db.close()
        raise HTTPException(status_code=401, detail="Invalid email or password")

    user = dict(row)
    await db.close()
    return {
        "access_token": create_token(user["id"], JWT_SECRET),
        "token_type": "bearer",
        "api_key": user["api_key"],
        "tier": user["tier"],
    }


@app.get("/auth/me")
async def get_me(user: dict = Depends(get_current_user)):
    return {
        "id": user["id"], "email": user["email"],
        "tier": user["tier"], "api_key": user["api_key"],
        "created_at": user["created_at"],
    }


@app.post("/api/scan")
async def scan_code(req: ScanRequest, user: dict = Depends(get_current_user)):
    require_pro(user)

    # Check quotas
    quota = await check_quota(user["id"])
    if not quota["ok"]:
        raise HTTPException(status_code=429, detail=quota["error"])

    # Enforce per-scan limits
    files = [f for f in req.files[:PRO_LIMITS["max_files_per_scan"]]]
    trimmed = [{"path": f.path, "content": f.content[:2000], "language": f.language or "unknown"} for f in files]

    start = time.time()
    findings = await run_ai_scan(trimmed, req.framework)

    # Save scan record
    db = await get_db()
    scan_id = str(_uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    await db.execute(
        "INSERT INTO scans (id, user_id, files_scanned, findings_count, framework, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (scan_id, user["id"], json.dumps([f["path"] for f in trimmed]),
         json.dumps({"local": 0, "cloud": len(findings), "total": len(findings)}),
         req.framework if req.framework != "auto" else None, now),
    )
    await db.commit()
    await db.close()

    duration_ms = int((time.time() - start) * 1000)
    sevs = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sevs[f.get("severity", "low")] = sevs.get(f.get("severity", "low"), 0) + 1

    # Refetch quota to get updated counts
    updated_quota = await check_quota(user["id"])

    return {
        "scan_id": scan_id,
        "findings": findings,
        "summary": {"total": len(findings), "by_severity": sevs, "files_scanned": len(files)},
        "usage": {
            "scans_used_month": updated_quota.get("scans_used_month", 0),
            "scans_limit_month": PRO_LIMITS["scans_per_month"],
            "remaining_month": updated_quota.get("remaining_month", 0),
        },
        "duration_ms": duration_ms,
    }
