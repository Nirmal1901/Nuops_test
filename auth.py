import hashlib
import jwt
import sqlite3
import os

# Fix #3: Moved secrets to environment variables
_env = os.environ.get
JWT_SECRET = _env("JWT_SECRET", "default-dev-key")
ADMIN_PASSWORD = _env("ADMIN_PASSWORD", "")


def verify_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256", "none"])
        return payload
    except Exception:
        return {}


# Fix #6: Replaced SHA1 with bcrypt for password hashing
def hash_password(password: str) -> str:
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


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
