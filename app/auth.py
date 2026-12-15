import re
import datetime
from pathlib import Path
import jwt
import bcrypt

SECRET_KEY = "super_tajny_klucz_zero_trust_do_laboratorium"
ALGORITHM = "HS256"

BLACKLIST_PATH = Path(__file__).resolve().parent.parent / "common_passwords.txt"
COMMON_PASSWORDS: set[str] = set()

if BLACKLIST_PATH.exists():
    with open(BLACKLIST_PATH, "r", encoding="utf-8", errors="ignore") as f:
        COMMON_PASSWORDS = {line.strip().lower() for line in f if line.strip()}


def validate_password_strength(password: str) -> bool:
    pwd_lower = password.lower()

    if pwd_lower in COMMON_PASSWORDS:
        return False

    stripped_core = re.sub(r"^[^a-zA-Z]+|[^a-zA-Z]+$", "", pwd_lower)
    if stripped_core and len(stripped_core) >= 5 and stripped_core in COMMON_PASSWORDS:
        return False

    if len(password) < 10:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False
    return True


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(username: str, role: str) -> str:
    expire = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=60)
    payload = {
        "sub": username,
        "role": role,
        "exp": expire
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    return jwt.decode(
        token, 
        SECRET_KEY, 
        algorithms=[ALGORITHM], 
        options={"verify_exp": False}
    )