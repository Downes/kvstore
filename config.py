# config.py — app configuration from environment variables
import os
import secrets


def _load_or_create_secret(data_dir, name):
    # Self-hosted installs need no .env: create the secret once and keep it
    # in the data volume, so restarts and rebuilds reuse the same value.
    path = os.path.join(data_dir, name)
    try:
        with open(path) as f:
            value = f.read().strip()
        if value:
            return value
    except FileNotFoundError:
        pass
    os.makedirs(data_dir, exist_ok=True)
    value = secrets.token_hex(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # another process created it first; use theirs
        with open(path) as f:
            return f.read().strip()
    with os.fdopen(fd, 'w') as f:
        f.write(value)
    return value


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', '')
    # Comma-separated list of allowed CORS origins, e.g. "https://clist.mooc.ca,http://localhost:8080"
    CORS_ORIGIN = [o.strip() for o in os.environ.get('CORS_ORIGIN', 'https://clist.mooc.ca').split(',')]
    DATA_DIR = os.environ.get('DATA_DIR', '/data')
    # Filesystem path to the paired CList static install's directory, where
    # defaults.js lives. Unset (the default) means this kvstore instance has
    # no paired CList install and never writes defaults.js — e.g. kvstore2,
    # which is an alternate backend for the same clist.mooc.ca install that
    # kvstore already writes to, not a second CList install of its own.
    CLIST_STATIC_DIR = os.environ.get('CLIST_STATIC_DIR', '')
    ISSUER_URL = os.environ.get('ISSUER_URL', 'https://kvstore.mooc.ca')
    # Known kvstore instances a did.html profile's Follow link may forward a
    # visitor's token to. mykvstore is a query-string param — never trust it
    # as a redirect/token-forwarding target without checking this allowlist.
    ALLOWED_KVSTORE_URLS = [
        u.strip() for u in os.environ.get(
            'ALLOWED_KVSTORE_URLS', 'https://kvstore.mooc.ca,https://kvstore.downes.ca'
        ).split(',')
    ]

    @classmethod
    def validate(cls):
        # An env value wins; otherwise use (or create) the one in the data volume
        if not cls.SECRET_KEY:
            cls.SECRET_KEY = _load_or_create_secret(cls.DATA_DIR, 'secret_key')
        if not cls.SECRET_KEY:
            raise ValueError("SECRET_KEY could not be loaded or created")
        # ISSUER_URL becomes every token's iss and every metadata endpoint, so
        # it must already be a canonical origin; fail at startup, not per token.
        from utils import canonical_origin
        if canonical_origin(cls.ISSUER_URL) is None:
            raise ValueError(
                f"ISSUER_URL must be a canonical https origin such as "
                f"https://kvstore.example.org (got {cls.ISSUER_URL!r})")
