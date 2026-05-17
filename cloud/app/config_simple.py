"""
VibeGuard Cloud — adapted for immediate deployment using Hermes venv packages.
SQLite backend, stdlib auth (no python-jose/passlib/stripe/sqlalchemy needed).
"""

import os

# Database
DATABASE_PATH = os.environ.get("VIBEGUARD_DB", os.path.expanduser("~/.vibeguard/cloud.db"))
os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)

# Auth
JWT_SECRET = os.environ.get("VIBEGUARD_JWT_SECRET", os.urandom(32).hex())
JWT_EXPIRE_MINUTES = 60

# AI Provider
AI_PROVIDER = os.environ.get("VIBEGUARD_AI_PROVIDER", "anthropic")
AI_MODEL = os.environ.get("VIBEGUARD_AI_MODEL", "claude-sonnet-4-6")
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")

# Stripe (optional — requires stripe package)
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
STRIPE_PRO_MONTHLY_PRICE_ID = os.environ.get("STRIPE_PRO_MONTHLY_PRICE_ID", "")
STRIPE_PRO_YEARLY_PRICE_ID = os.environ.get("STRIPE_PRO_YEARLY_PRICE_ID", "")

# Server
HOST = os.environ.get("VIBEGUARD_HOST", "0.0.0.0")
PORT = int(os.environ.get("VIBEGUARD_PORT", "8000"))
DEBUG = os.environ.get("VIBEGUARD_DEBUG", "").lower() in ("1", "true", "yes")
