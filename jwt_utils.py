# jwt_utils.py — EC P-256 keypair management, JWT issuance, and JWKS export
import base64
import hashlib
import os
import secrets
import time
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, load_pem_private_key
)

JWT_LIFETIME_DAYS = 30
SERVICE_TOKEN_LIFETIME = 600  # seconds (CList service-authentication spec §6.3)


def _key_path():
    from config import Config
    return os.path.join(Config.DATA_DIR, 'jwk_private.pem')


def _load_or_create_key():
    """Load existing EC P-256 private key from disk, or generate and persist a new one."""
    path = _key_path()
    if os.path.exists(path):
        with open(path, 'rb') as f:
            return load_pem_private_key(f.read(), password=None)
    key = generate_private_key(SECP256R1())
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(pem)
    return key


# Load/create key once at import time
_private_key = _load_or_create_key()
_public_key = _private_key.public_key()


def _b64url(data: bytes) -> str:
    """URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _key_id() -> str:
    """Stable kid for the current signing key, derived from the public key
    itself so it doesn't change across restarts. Only one key exists today,
    but remote JWKS clients (PyJWKClient et al.) require every key to carry
    a kid to even be considered a signing key — without this, local JWKS
    verification fails outright regardless of `use: sig`. Also lets a
    future key rotation publish old + new keys side by side and have
    verifiers pick the right one via the token header's kid (see
    /srv/TODO.md)."""
    nums = _public_key.public_numbers()
    raw = nums.x.to_bytes(32, 'big') + nums.y.to_bytes(32, 'big')
    return hashlib.sha256(raw).hexdigest()[:16]


_kid = _key_id()


def get_jwks() -> dict:
    """Return the public key as a JWKS document."""
    nums = _public_key.public_numbers()
    return {
        'keys': [{
            'kty': 'EC',
            'crv': 'P-256',
            'use': 'sig',
            'alg': 'ES256',
            'kid': _kid,
            'x': _b64url(nums.x.to_bytes(32, 'big')),
            'y': _b64url(nums.y.to_bytes(32, 'big')),
        }]
    }


def issue_jwt(username: str, issuer_url: str) -> tuple:
    """Issue a signed JWT. Returns (token_string, expires_datetime)."""
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=JWT_LIFETIME_DAYS)
    token = jwt.encode(
        {'sub': username, 'iss': issuer_url, 'iat': now, 'exp': expires},
        _private_key,
        algorithm='ES256',
        headers={'kid': _kid},
    )
    return token, expires


def is_jwt(token: str) -> bool:
    """Return True if this looks like a JWT (three dot-separated base64url segments)."""
    return token.count('.') == 2


def issue_service_token(username: str, issuer_url: str, audience: str,
                        client_id: str) -> tuple:
    """Issue a service token for exactly one service (CList
    service-authentication spec §6.3). Returns (token_string, lifetime_seconds).
    The at+jwt type and the aud claim keep it from ever passing as a session
    token, here or at services still verifying session JWTs."""
    now = int(time.time())
    token = jwt.encode(
        {'iss': issuer_url, 'sub': username, 'aud': audience,
         'iat': now, 'exp': now + SERVICE_TOKEN_LIFETIME,
         'jti': secrets.token_urlsafe(16), 'client_id': client_id},
        _private_key,
        algorithm='ES256',
        headers={'kid': _kid, 'typ': 'at+jwt'},
    )
    return token, SERVICE_TOKEN_LIFETIME


def sign_host_request(claims: dict, typ: str) -> str:
    """Sign a host-agreement request with this issuer's key (draft
    docs/host-agreements.md §5.3.2), so the receiving host can verify it
    against our published JWKS. The typ keeps it from passing as any token."""
    return jwt.encode(claims, _private_key, algorithm='ES256',
                      headers={'kid': _kid, 'typ': typ})


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _is_revoked(username: str, token: str) -> bool:
    from db_utils import get_user_session
    from models_user_kv import RevokedToken
    session = get_user_session(username)
    try:
        return session.get(RevokedToken, _token_hash(token)) is not None
    finally:
        session.close()


def verify_jwt(token: str) -> str | None:
    """Verify a session JWT issued by this server. Returns username (sub claim)
    or None if invalid. Service tokens and revoked session tokens are refused,
    so every issuer route accepts only live session tokens (CList
    service-authentication spec §6.5, §10.4)."""
    try:
        if jwt.get_unverified_header(token).get('typ') == 'at+jwt':
            return None
        payload = jwt.decode(token, _public_key, algorithms=['ES256'])
    except jwt.PyJWTError:
        return None
    username = payload.get('sub')
    if 'aud' in payload or not username:
        return None
    return None if _is_revoked(username, token) else username


def revoke_session_jwt(token: str) -> str:
    """Revoke a session JWT issued by this server until it would have expired.
    Returns 'revoked', 'service' (a service token, which cannot be revoked and
    expires on its own) or 'invalid' (bad signature, or already expired so
    there is nothing left to revoke)."""
    try:
        header = jwt.get_unverified_header(token)
        payload = jwt.decode(token, _public_key, algorithms=['ES256'],
                             options={'verify_exp': False, 'verify_aud': False})
    except jwt.PyJWTError:
        return 'invalid'
    if header.get('typ') == 'at+jwt' or 'aud' in payload:
        return 'service'
    username, exp = payload.get('sub'), payload.get('exp')
    if not username or not isinstance(exp, (int, float)) or exp <= time.time():
        return 'invalid'

    from db_utils import get_user_session
    from models_user_kv import RevokedToken
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    session = get_user_session(username)
    try:
        # drop entries whose tokens have expired anyway, then record this one
        session.query(RevokedToken).filter(RevokedToken.expires < now).delete()
        session.merge(RevokedToken(
            token_hash=_token_hash(token),
            expires=datetime.fromtimestamp(exp, timezone.utc).replace(tzinfo=None),
        ))
        session.commit()
    finally:
        session.close()
    return 'revoked'
