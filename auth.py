# auth.py — registration, login, logout routes (JSON API)
import base64
import json
import re
import bcrypt
import logging
from datetime import datetime
from flask import Blueprint, request, jsonify
from flask_limiter.util import get_remote_address
from db_utils import get_user_session, user_db_exists
from models_user_kv import User
from utils import generate_opaque_token, hash_token, parse_token, token_expiry, canonical_origin
from jwt_utils import is_jwt, issue_jwt, verify_jwt, issue_service_token, revoke_session_jwt
from config import Config
from extensions import limiter

TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange'
ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token'
_CLIENT_ID_RE = re.compile(r'^[A-Za-z0-9._:-]{1,64}$')

auth_bp = Blueprint('auth', __name__)
log = logging.getLogger(__name__)


def _valid_auth_hash(h):
    """auth_hash must be a 64-character lowercase hex string (256-bit PBKDF2 output)."""
    return isinstance(h, str) and len(h) == 64 and all(c in '0123456789abcdef' for c in h)


@auth_bp.route("/verify", methods=["GET"])
def verify():
    """Validate a Bearer token. Returns 200 + username if valid, 401 if not.
    Used by proxyp (and any other internal service) to check kvstore auth."""
    auth_header = request.headers.get('Authorization', '')
    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return jsonify({'error': 'Authorization header required'}), 401

    token_str = parts[1]

    # JWT path — verify cryptographically, no DB lookup needed
    if is_jwt(token_str):
        username = verify_jwt(token_str)
        if not username:
            return jsonify({'error': 'Invalid or expired token'}), 401
        return jsonify({'username': username}), 200

    # Opaque token path — kept for backwards compatibility with existing sessions
    username, raw_token = parse_token(token_str)
    if not username:
        return jsonify({'error': 'Malformed token'}), 401

    session = get_user_session(username)
    try:
        user = session.query(User).filter_by(username=username).first()
        if not user or user.api_token_hash != hash_token(raw_token):
            return jsonify({'error': 'Invalid token'}), 401
        if user.token_expires and user.token_expires < datetime.utcnow():
            return jsonify({'error': 'Token expired'}), 401
        return jsonify({'username': username}), 200
    finally:
        session.close()


@auth_bp.route("/register", methods=["POST"])
@limiter.limit("5 per hour")
def register():
    """
    Create a new user account.
    Expects JSON: { "username": str, "auth_hash": hex64 }
    auth_hash = PBKDF2(password, username+"_auth", 100k iterations) — derived client-side.
    Server stores bcrypt(auth_hash). Server never sees the raw password or encryption key.
    """
    data = request.get_json(silent=True) or {}
    username = data.get('username', '').strip().lower()
    auth_hash = data.get('auth_hash', '')

    if not username:
        return jsonify({'error': 'username is required'}), 400
    if not re.match(r'^[a-z0-9][a-z0-9._-]{2,31}$', username):
        return jsonify({'error': 'Username must be 3–32 characters, start with a letter or digit, and contain only letters, digits, dots, hyphens, and underscores'}), 400
    if not _valid_auth_hash(auth_hash):
        return jsonify({'error': 'auth_hash must be a 64-char lowercase hex string'}), 400

    session = get_user_session(username)
    try:
        if session.query(User).filter_by(username=username).first():
            return jsonify({'error': 'User already exists'}), 409

        stored = bcrypt.hashpw(bytes.fromhex(auth_hash), bcrypt.gensalt()).decode()
        session.add(User(username=username, auth_hash=stored))
        session.commit()
        log.info("Registered new user: %s", username)
        return jsonify({'message': 'Registration successful'}), 201
    finally:
        session.close()


@auth_bp.route("/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    """
    Authenticate a user and return a long-lived opaque token.
    Expects JSON: { "username": str, "auth_hash": hex64 }
    Returns: { "token": str, "username": str, "expires": ISO8601 }
    """
    data = request.get_json(silent=True) or {}
    username = data.get('username', '').strip().lower()
    auth_hash = data.get('auth_hash', '')

    if not username or not _valid_auth_hash(auth_hash):
        return jsonify({'error': 'username and valid auth_hash required'}), 400

    session = get_user_session(username)
    try:
        user = session.query(User).filter_by(username=username).first()
        if not user:
            return jsonify({'error': 'Invalid credentials'}), 401

        if not bcrypt.checkpw(bytes.fromhex(auth_hash), user.auth_hash.encode()):
            return jsonify({'error': 'Invalid credentials'}), 401

        log.info("Login successful: %s", username)
        token, expires = issue_jwt(username, Config.ISSUER_URL)
        response = jsonify({
            'token': token,
            'username': username,
            'expires': expires.isoformat(),
        })
        # responses carrying a credential must never be cached (spec §6.2)
        response.headers['Cache-Control'] = 'no-store'
        return response, 200
    finally:
        session.close()


def _oauth_response(body, status=200):
    """JSON response for the OAuth endpoints; never cacheable (spec §6.2)."""
    response = jsonify(body)
    response.status_code = status
    response.headers['Cache-Control'] = 'no-store'
    return response


def _oauth_error(code, description):
    # RFC 6749 §5.2 error shape, shared by token exchange and revocation
    return _oauth_response({'error': code, 'error_description': description}, 400)


def _token_exchange_rate_key():
    """Rate-limit token exchange per user (spec §6.1). Requests without a
    valid session token fall back to the client address, so a forged token
    can't spend someone else's allowance."""
    username = verify_jwt(request.form.get('subject_token', ''))
    return f'user:{username}' if username else get_remote_address()


@auth_bp.route("/token", methods=["POST"])
@limiter.limit("60 per minute")
@limiter.limit("30 per minute", key_func=_token_exchange_rate_key)
def token_exchange():
    """
    Exchange a session token for a service token naming one service
    (OAuth 2.0 Token Exchange, RFC 8693, with an RFC 8707 resource).
    See CList docs/service-authentication.md §6.1–6.3.
    """
    form = request.form
    # RFC 6749: request parameters must not be repeated; resource is counted below
    for key in form:
        if key != 'resource' and len(form.getlist(key)) > 1:
            return _oauth_error('invalid_request', f'{key} given more than once')

    if form.get('grant_type') != TOKEN_EXCHANGE_GRANT:
        return _oauth_error('unsupported_grant_type', 'only token exchange is supported')
    if form.get('subject_token_type') != ACCESS_TOKEN_TYPE:
        return _oauth_error('invalid_request', 'subject_token_type must be access_token')
    if form.get('requested_token_type', ACCESS_TOKEN_TYPE) != ACCESS_TOKEN_TYPE:
        return _oauth_error('invalid_request', 'requested_token_type must be access_token')
    for unsupported in ('audience', 'actor_token', 'actor_token_type', 'scope'):
        if unsupported in form:
            return _oauth_error('invalid_request', f'{unsupported} is not supported')

    client_id = form.get('client_id', '')
    if not _CLIENT_ID_RE.match(client_id):
        return _oauth_error('invalid_request', 'client_id is required')

    # exactly one service per token, named by its canonical origin
    resources = form.getlist('resource')
    if len(resources) != 1:
        return _oauth_error('invalid_target', 'exactly one resource is required')
    resource = resources[0]
    if canonical_origin(resource) is None:
        return _oauth_error('invalid_target', 'resource must be a canonical https origin')
    if resource == Config.ISSUER_URL:
        return _oauth_error('invalid_target', 'resource must not be this issuer')

    # verify_jwt accepts only live session tokens: no service tokens (no
    # chaining), nothing revoked or expired
    username = verify_jwt(form.get('subject_token', ''))
    if not username:
        return _oauth_error('invalid_request', 'subject_token is not a valid session token')

    token, lifetime = issue_service_token(username, Config.ISSUER_URL, resource, client_id)
    log.info("Service token issued: user=%s aud=%s client_id=%s", username, resource, client_id)
    return _oauth_response({
        'access_token': token,
        'issued_token_type': ACCESS_TOKEN_TYPE,
        'token_type': 'Bearer',
        'expires_in': lifetime,
    })


@auth_bp.route("/revoke", methods=["POST"])
@limiter.limit("30 per minute")
def revoke():
    """
    Revoke a session token (OAuth 2.0 Token Revocation, RFC 7009), used by
    CList on logout. See CList docs/service-authentication.md §10.4.
    Unknown or invalid tokens still get 200, as RFC 7009 requires.
    """
    token = request.form.get('token', '')
    if not token:
        return _oauth_error('invalid_request', 'token is required')

    if is_jwt(token):
        outcome = revoke_session_jwt(token)
        if outcome == 'service':
            return _oauth_error('unsupported_token_type',
                                'service tokens expire on their own and cannot be revoked')
        if outcome == 'revoked':
            log.info("Session token revoked")
        return _oauth_response({})

    # legacy opaque token: clear its stored hash, as /auth/logout does
    username, raw_token = parse_token(token)
    if username and user_db_exists(username):
        session = get_user_session(username)
        try:
            user = session.query(User).filter_by(username=username).first()
            if user and user.api_token_hash == hash_token(raw_token):
                user.api_token_hash = None
                user.token_expires = None
                session.commit()
                log.info("Opaque token revoked for %s", username)
        finally:
            session.close()
    return _oauth_response({})


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """
    Invalidate the current token.
    Expects: Authorization: Bearer <token>
    """
    auth_header = request.headers.get('Authorization', '')
    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return jsonify({'error': 'No valid token'}), 401

    token_str = parts[1]
    if is_jwt(token_str):
        return jsonify({'message': 'Logged out'}), 200

    from utils import parse_token
    username, raw_token = parse_token(token_str)
    if not username:
        return jsonify({'error': 'Malformed token'}), 401

    session = get_user_session(username)
    try:
        user = session.query(User).filter_by(username=username).first()
        if user:
            user.api_token_hash = None
            user.token_expires = None
            session.commit()
        return jsonify({'message': 'Logged out'}), 200
    finally:
        session.close()


@auth_bp.route("/did", methods=["PUT"])
def register_did():
    """Register or update the user's Ed25519 public key and DID profile.
    Stores user-controlled parts; full DID document is assembled at serve time."""

    # Verify auth (same pattern as /verify)
    auth_header = request.headers.get('Authorization', '')
    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return jsonify({'error': 'Authorization header required'}), 401
    token_str = parts[1]
    if is_jwt(token_str):
        username = verify_jwt(token_str)
        if not username:
            return jsonify({'error': 'Invalid or expired token'}), 401
    else:
        username, raw_token = parse_token(token_str)
        if not username:
            return jsonify({'error': 'Malformed token'}), 401
        session = get_user_session(username)
        try:
            user = session.query(User).filter_by(username=username).first()
            if not user or user.api_token_hash != hash_token(raw_token):
                return jsonify({'error': 'Invalid token'}), 401
        finally:
            session.close()

    data = request.get_json(silent=True) or {}
    jwk          = data.get('publicKeyJwk')
    did_key      = data.get('didKey', '')
    services     = data.get('service', [])
    also_known_as = data.get('alsoKnownAs', [])

    # Validate Ed25519 OKP JWK
    if not jwk or jwk.get('kty') != 'OKP' or jwk.get('crv') != 'Ed25519' or not jwk.get('x'):
        return jsonify({'error': 'publicKeyJwk must be an Ed25519 OKP JWK with x coordinate'}), 400
    try:
        x_bytes = base64.urlsafe_b64decode(jwk['x'] + '==')
        if len(x_bytes) != 32:
            raise ValueError
    except Exception:
        return jsonify({'error': 'publicKeyJwk.x must be base64url-encoded 32 bytes'}), 400

    # Validate client-computed did:key (Ed25519 did:key always starts did:key:z6Mk)
    if not re.match(r'^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]+$', did_key):
        return jsonify({'error': 'didKey must be a valid Ed25519 did:key (did:key:z6Mk...)'}), 400

    # Validate services array
    if not isinstance(services, list):
        return jsonify({'error': 'service must be an array'}), 400
    for svc in services:
        if not all(k in svc for k in ('id', 'type', 'serviceEndpoint')):
            return jsonify({'error': 'each service must have id, type, and serviceEndpoint'}), 400

    # Validate alsoKnownAs array
    if not isinstance(also_known_as, list) or not all(isinstance(a, str) for a in also_known_as):
        return jsonify({'error': 'alsoKnownAs must be an array of strings'}), 400

    profile = {'publicKeyJwk': jwk, 'didKey': did_key, 'service': services, 'alsoKnownAs': also_known_as}
    session = get_user_session(username)
    try:
        user = session.query(User).filter_by(username=username).first()
        user.did_document = json.dumps(profile)
        session.commit()
    finally:
        session.close()

    log.info("DID profile registered for %s: %s", username, did_key)
    return jsonify({'message': 'DID profile registered', 'didKey': did_key}), 200


@auth_bp.route("/did", methods=["DELETE"])
def delete_did():
    """Remove the user's DID profile. The public DID document will return 404 after this."""

    auth_header = request.headers.get('Authorization', '')
    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return jsonify({'error': 'Authorization header required'}), 401
    token_str = parts[1]
    if is_jwt(token_str):
        username = verify_jwt(token_str)
        if not username:
            return jsonify({'error': 'Invalid or expired token'}), 401
    else:
        username, raw_token = parse_token(token_str)
        if not username:
            return jsonify({'error': 'Malformed token'}), 401
        session = get_user_session(username)
        try:
            user = session.query(User).filter_by(username=username).first()
            if not user or user.api_token_hash != hash_token(raw_token):
                return jsonify({'error': 'Invalid token'}), 401
        finally:
            session.close()

    session = get_user_session(username)
    try:
        user = session.query(User).filter_by(username=username).first()
        if not user:
            return jsonify({'error': 'User not found'}), 404
        user.did_document = None
        session.commit()
    finally:
        session.close()

    log.info("DID profile removed for %s", username)
    return jsonify({'message': 'DID profile removed'}), 200
