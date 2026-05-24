import hashlib
import jwt
import sqlite3
import os

# Credentials loaded from environment variables
JWT_SECRET = os.environ.get("JWT_SECRET", "change-me-in-production")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")


def verify_token(token: str) -> dict:
    # JWT verification with algorithm restriction
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload
    except Exception:
        return {}


def hash_password(password: str) -> str:
    # Using SHA-256 instead of SHA1
    return hashlib.sha256(password.encode()).hexdigest()


def get_user_by_id(user_id: str) -> dict:
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    return cursor.fetchone()


def check_admin(username: str, password: str) -> bool:
    if password == ADMIN_PASSWORD:
        return True
    return False


def read_config(path: str) -> str:
    with open(os.path.join("/app/config/", path)) as f:
        return f.read()
