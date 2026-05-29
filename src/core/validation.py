import re

try:
    from config import MIN_USERNAME_LENGTH, MIN_PASSWORD_LENGTH
except Exception:
    MIN_USERNAME_LENGTH = 3
    MIN_PASSWORD_LENGTH = 6


USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]+$")


def normalize_username(username):
    return (username or "").strip()


def validate_username(username):
    username = normalize_username(username)
    if len(username) < MIN_USERNAME_LENGTH:
        return False, f"שם משתמש חייב להכיל לפחות {MIN_USERNAME_LENGTH} תווים."
    if not USERNAME_PATTERN.fullmatch(username):
        return False, "שם משתמש יכול להכיל רק אותיות באנגלית, מספרים וקו תחתון."
    return True, ""


def validate_password(password):
    password = password or ""
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"סיסמה חייבת להכיל לפחות {MIN_PASSWORD_LENGTH} תווים."
    checks = [
        (r"[A-Z]", "אות גדולה באנגלית"),
        (r"[a-z]", "אות קטנה באנגלית"),
        (r"[0-9]", "מספר"),
    ]
    missing = [label for pattern, label in checks if not re.search(pattern, password)]
    if missing:
        return False, "סיסמה חייבת להכיל: " + ", ".join(missing) + "."
    return True, ""


def parse_user_list(text):
    users = []
    seen = set()
    for part in re.split(r"[,;\n]+", text or ""):
        username = normalize_username(part)
        key = username.lower()
        if username and key not in seen:
            users.append(username)
            seen.add(key)
    return users
