# utils.py — token generation and hashing helpers
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

TOKEN_LIFETIME_DAYS = 365


def generate_opaque_token(username):
    """Return a token in 'username:hex32' format.
    The username prefix lets the server locate the right per-user DB
    without a separate token-lookup table."""
    return f"{username}:{secrets.token_hex(32)}"


def hash_token(token):
    """SHA-256 hash of a token for safe DB storage."""
    return hashlib.sha256(token.encode()).hexdigest()


def token_expiry():
    """Return expiry datetime for a freshly issued token."""
    return datetime.now(timezone.utc) + timedelta(days=TOKEN_LIFETIME_DAYS)


def canonical_origin(value):
    """Return value if it is already an https origin in canonical form
    (CList service-authentication spec §4.1): lowercase host, default port
    omitted, no path, query, fragment, user info or trailing slash.
    Anything else returns None — values are never repaired, only accepted."""
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != 'https' or not parts.hostname:
        return None
    if parts.username or parts.password or parts.path or parts.query or parts.fragment:
        return None
    rebuilt = f"https://{parts.hostname}" + (f":{port}" if port and port != 443 else "")
    return value if value == rebuilt else None


def parse_token(raw_token):
    """Split 'username:hex' into (username, raw_token). Returns (None, None) if malformed."""
    parts = raw_token.split(':', 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None, None
    return parts[0], raw_token
