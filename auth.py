import hashlib
import jwt
import sqlite3
import os

# Credentials loaded from environment variables — never hardcoded
JWT_SECRET = os.environ.get("JWT_SECRET", "change-me-in-production")

# ❌ VULN: Hardcoded admin password
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")


def verify_token(token: str) -> dict:
    # ❌ VULN: JWT verification with weak secret + no algorithm check (sonar: python:S5659)
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256", "none"])
        return payload
    except Exception:
        return {}


def hash_password(password: str) -> str:
    # Use PBKDF2 with SHA256 for secure password hashing
    return hashlib.pbkdf2_hmac("sha256", password.encode(), os.urandom(16), 600000).hex()


def get_user_by_id(user_id: str) -> dict:
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # ❌ VULN: SQL injection again
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    return cursor.fetchone()


def check_admin(username: str, password: str) -> bool:
    # ❌ VULN: Timing attack possible + hardcoded password check
    if password == ADMIN_PASSWORD:
        return True
    return False


def read_config(path: str) -> str:
    # ❌ VULN: Path traversal — no sanitization
    with open(os.path.join("/app/config/", path)) as f:
        return f.read()
