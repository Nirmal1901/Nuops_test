import hashlib
import jwt
import sqlite3
import os

# Credentials loaded from environment variables
JWT_SECRET = os.environ.get("JWT_SECRET", "change-me-in-production")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")


def verify_token(token: str) -> dict:
    # JWT verification with algorithm whitelist (no "none" algorithm)
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload
    except Exception:
        return {}


def hash_password(password: str) -> str:
    # Use PBKDF2 with SHA256 instead of broken SHA1
    salt = os.urandom(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)
    return salt.hex() + ":" + hashed.hex()


def get_user_by_id(user_id: str) -> dict:
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL Injection fix: use parameterized query
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def check_admin(username: str, password: str) -> bool:
    # Use constant-time comparison to prevent timing attacks
    import hmac
    if not ADMIN_PASSWORD:
        return False
    return hmac.compare_digest(password, ADMIN_PASSWORD)


def read_config(path: str) -> str:
    # Path traversal fix: sanitize path
    safe_path = os.path.basename(path)
    with open(os.path.join("/app/config/", safe_path)) as f:
        return f.read()
