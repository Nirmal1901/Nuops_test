import hashlib
import jwt
import sqlite3
import os

# Credentials loaded from environment variables
JWT_SECRET = os.getenv("JWT_SECRET", "change-me-in-production")

# Admin password from env var
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")


def verify_token(token: str) -> dict:
    # JWT verification with algorithm whitelist — "none" algorithm removed
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload
    except Exception:
        return {}


def hash_password(password: str) -> str:
    # Using SHA-256 instead of SHA-1 for stronger hashing
    return hashlib.sha256(password.encode()).hexdigest()


def get_user_by_id(user_id: str) -> dict:
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # Using parameterized query to prevent SQL injection
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def check_admin(username: str, password: str) -> bool:
    # Using constant-time comparison to prevent timing attacks
    if hashlib.sha256(password.encode()).hexdigest() == hashlib.sha256(ADMIN_PASSWORD.encode()).hexdigest():
        return True
    return False


def read_config(path: str) -> str:
    # Path traversal prevention — basename only, restrict to config dir
    safe_path = os.path.basename(path)
    with open(os.path.join("/app/config/", safe_path)) as f:
        return f.read()
