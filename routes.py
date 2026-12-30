# routes.py — KV store API routes + discussions registry
import os
import json
import time
import base64
import logging
from datetime import datetime
from flask import Blueprint, request, jsonify, Response, render_template
from urllib.parse import urlparse
from config import Config
from db_utils import get_user_session
from models_user_kv import KeyValue, User
from utils import hash_token, parse_token
from jwt_utils import is_jwt, verify_jwt
from functools import wraps

routes_bp = Blueprint('routes', __name__)
log = logging.getLogger(__name__)

DISCUSSIONS_FILE = os.path.join(os.path.dirname(__file__), 'discussions.json')
DISCUSSION_EXPIRY = 300  # seconds


# ------------------------------------------------------------------------------
# TOKEN AUTHENTICATION
# ------------------------------------------------------------------------------

def token_required(f):
    """Decorator: verify Bearer token (JWT or opaque), inject username into route."""
    @wraps(f)
    def decorated(*args, **kwargs):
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
            return f(username, *args, **kwargs)

        # Opaque token path — kept for backwards compatibility with existing sessions
        username, raw_token = parse_token(token_str)
        if not username:
            return jsonify({'error': 'Malformed token'}), 401

        token_hash = hash_token(raw_token)
        session = get_user_session(username)
        try:
            user = session.query(User).filter_by(username=username).first()
            if not user or user.api_token_hash != token_hash:
                return jsonify({'error': 'Invalid token'}), 401
            if user.token_expires and user.token_expires < datetime.utcnow():
                return jsonify({'error': 'Token expired'}), 401
        finally:
            session.close()

        return f(username, *args, **kwargs)
    return decorated


# ------------------------------------------------------------------------------
# KEY-VALUE ROUTES
# ------------------------------------------------------------------------------

@routes_bp.route('/get_kvs/', methods=['GET'])
@token_required
def get_kvs(username):
    """Return all KV pairs for the authenticated user."""
    session = get_user_session(username)
    try:
        kvs = session.query(KeyValue).all()
        return jsonify([{'key': kv.key, 'value': kv.value} for kv in kvs])
    finally:
        session.close()


@routes_bp.route('/add_kv/', methods=['POST'])
@token_required
def add_kv(username):
    """Add a new KV pair. Fails if key already exists."""
    data = request.get_json(silent=True) or {}
    key = data.get('key', '').strip()
    value = data.get('value', '')

    if not key or not value:
        return jsonify({'error': 'key and value are required'}), 400

    session = get_user_session(username)
    try:
        if session.query(KeyValue).filter_by(key=key).first():
            return jsonify({'error': 'Key already exists'}), 409
        session.add(KeyValue(key=key, value=value))
        session.commit()
        return jsonify({'message': 'Added'}), 201
    finally:
        session.close()


@routes_bp.route('/update_kv/', methods=['POST'])
@token_required
def update_kv(username):
    """Update an existing KV pair."""
    data = request.get_json(silent=True) or {}
    key = data.get('key', '').strip()
    new_value = data.get('value', '')

    if not key or not new_value:
        return jsonify({'error': 'key and value are required'}), 400

    session = get_user_session(username)
    try:
        kv = session.query(KeyValue).filter_by(key=key).first()
        if not kv:
            return jsonify({'error': 'Key not found'}), 404
        kv.value = new_value
        session.commit()
        return jsonify({'message': 'Updated'})
    finally:
        session.close()


@routes_bp.route('/delete_kv/', methods=['POST'])
@token_required
def delete_kv(username):
    """Delete a KV pair by key."""
    data = request.get_json(silent=True) or {}
    key = data.get('key', '').strip()

    if not key:
        return jsonify({'error': 'key is required'}), 400

    session = get_user_session(username)
    try:
        kv = session.query(KeyValue).filter_by(key=key).first()
        if not kv:
            return jsonify({'error': 'Key not found'}), 404
        session.delete(kv)
        session.commit()
        return jsonify({'message': 'Deleted'})
    finally:
        session.close()


# ------------------------------------------------------------------------------
# DISCUSSIONS REGISTRY  (to be extracted to its own app later)
# ------------------------------------------------------------------------------

@routes_bp.route('/api/discussions', methods=['POST', 'GET', 'DELETE'])
def manage_discussions():
    """Unauthenticated P2P discussion peer registry with 5-minute TTL."""
    if not os.path.exists(DISCUSSIONS_FILE):
        if request.method != 'POST':
            return jsonify({'error': 'No discussions file found'}), 404
        with open(DISCUSSIONS_FILE, 'w') as f:
            json.dump([], f)

    def load():
        try:
            with open(DISCUSSIONS_FILE) as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return []

    def save(d):
        with open(DISCUSSIONS_FILE, 'w') as f:
            json.dump(d, f)

    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        name = data.get('name')
        peer_id = data.get('peerId')
        if not name or not peer_id:
            return jsonify({'error': 'name and peerId required'}), 400
        discussions = load()
        for d in discussions:
            if d['name'] == name:
                d['timestamp'] = int(time.time())
                break
        else:
            discussions.append({'name': name, 'peerId': peer_id, 'timestamp': int(time.time())})
        save(discussions)
        return jsonify({'message': 'Discussion advertised'}), 201

    elif request.method == 'GET':
        now = int(time.time())
        discussions = [d for d in load() if now - d['timestamp'] <= DISCUSSION_EXPIRY]
        save(discussions)
        return jsonify(discussions), 200

    elif request.method == 'DELETE':
        data = request.get_json(silent=True) or {}
        name = data.get('name')
        if not name:
            return jsonify({'error': 'name required'}), 400
        discussions = load()
        updated = [d for d in discussions if d['name'] != name]
        if len(updated) == len(discussions):
            return jsonify({'error': 'Discussion not found'}), 404
        save(updated)
        return jsonify({'message': 'Removed'}), 200


# ------------------------------------------------------------------------------
# DID DOCUMENT
# ------------------------------------------------------------------------------

_BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def _ed25519_multibase(jwk_x):
    """Express an Ed25519 public key (JWK `x`) as a Multikey publicKeyMultibase.

    The value is 'z' + base58btc(0xed 0x01 || 32-byte key), the same string as
    the did:key suffix. Derived from the stored JWK rather than the stored
    didKey, because PUT /auth/did does not check that the two match, and the
    JWK is what has always been published as this method's key.
    """
    raw = base64.urlsafe_b64decode(jwk_x + '=' * (-len(jwk_x) % 4))
    data = b'\xed\x01' + raw
    # base58btc: big-integer conversion, with one '1' per leading zero byte
    num = int.from_bytes(data, 'big')
    out = ''
    while num:
        num, rem = divmod(num, 58)
        out = _BASE58_ALPHABET[rem] + out
    pad = len(data) - len(data.lstrip(b'\x00'))
    return 'z' + '1' * pad + out


@routes_bp.route('/users/<username>/did.json', methods=['GET'])
def get_did_document(username):
    """Public DID document endpoint. Resolves did:web:...:users:<username>."""
    session = get_user_session(username)
    try:
        user = session.query(User).filter_by(username=username).first()
        if not user or not user.did_document:
            return jsonify({'error': 'DID not found'}), 404
        try:
            profile = json.loads(user.did_document)
        except (ValueError, TypeError):
            return jsonify({'error': 'DID profile corrupt'}), 500
    finally:
        session.close()

    domain  = urlparse(Config.ISSUER_URL).netloc
    did_web = f"did:web:{domain}:users:{username}"
    key_id  = f"{did_web}#key-1"

    services = [{
        'id': f"{did_web}#kvstore",
        'type': 'KVStore',
        'serviceEndpoint': Config.ISSUER_URL,
    }] + profile.get('service', [])

    doc = {
        '@context': [
            'https://www.w3.org/ns/did/v1',
            'https://www.w3.org/ns/cid/v1',
        ],
        'id': did_web,
        'alsoKnownAs': [profile['didKey']] + profile.get('alsoKnownAs', []),
        # Multikey form (service-authentication spec section 7.5); CList reads
        # this and the older JsonWebKey2020 form alike
        'verificationMethod': [{
            'id': key_id,
            'type': 'Multikey',
            'controller': did_web,
            'publicKeyMultibase': _ed25519_multibase(profile['publicKeyJwk']['x']),
        }],
        'authentication': [key_id],
        'assertionMethod': [key_id],
        'service': services,
    }

    return Response(json.dumps(doc, indent=2), status=200, mimetype='application/did+ld+json')


@routes_bp.route('/users/<username>/did.html', methods=['GET'])
def get_did_profile(username):
    """Human-readable public profile page for a kvstore user."""
    session = get_user_session(username)
    try:
        user = session.query(User).filter_by(username=username).first()
        if not user:
            return "User not found", 404
        profile = {}
        if user.did_document:
            try:
                profile = json.loads(user.did_document)
            except (ValueError, TypeError):
                pass
    finally:
        session.close()

    domain  = urlparse(Config.ISSUER_URL).netloc
    did_web = f"did:web:{domain}:users:{username}"

    # Collect linked social accounts from alsoKnownAs, excluding bare DID keys
    linked = [a for a in profile.get('alsoKnownAs', []) if not a.startswith('did:key:')]

    # mykvstore is attacker-controllable (query string) and drives where the
    # Follow link forwards the visitor's own token — only allow it through if
    # it's a kvstore instance we actually know about.
    mykvstore = request.args.get('mykvstore', '').strip()
    if mykvstore not in Config.ALLOWED_KVSTORE_URLS:
        mykvstore = ''

    return render_template('did_profile.html',
        username=username,
        did=did_web,
        issuer_url=Config.ISSUER_URL,
        linked_accounts=linked,
        mykvstore=mykvstore,
    )


@routes_bp.route('/users/by-handle', methods=['GET'])
def lookup_by_handle():
    """Find users whose DID document lists the given social handle.
    Public — no auth required. Searches SocialWebAccount service endpoints
    and alsoKnownAs entries across all registered users.
    Returns: {"results": [{"did": ..., "username": ...}, ...]}
    """
    handle = request.args.get('handle', '').strip()
    if not handle:
        return jsonify({'error': 'handle required'}), 400

    handle_lower = handle.lower()
    domain   = urlparse(Config.ISSUER_URL).netloc
    data_dir = os.environ.get('DATA_DIR', '/data')

    matches = []
    try:
        db_files = sorted(f for f in os.listdir(data_dir) if f.endswith('.db'))
    except OSError as e:
        log.error('by-handle: cannot list data dir: %s', e)
        return jsonify({'error': 'Server error'}), 500

    for db_file in db_files:
        username = db_file[:-3]
        session = get_user_session(username)
        try:
            user = session.query(User).filter_by(username=username).first()
            if not user or not user.did_document:
                continue
            try:
                profile = json.loads(user.did_document)
            except (ValueError, TypeError):
                continue

            did_web = f"did:web:{domain}:users:{username}"
            found = False

            # Primary: SocialWebAccount service endpoints (e.g. "user@mastodon.social")
            for svc in profile.get('service', []):
                if svc.get('type') == 'SocialWebAccount':
                    if svc.get('serviceEndpoint', '').lower() == handle_lower:
                        matches.append({'did': did_web, 'username': username})
                        found = True
                        break

            # Fallback: alsoKnownAs (e.g. "at://user.bsky.social")
            if not found:
                for aka in profile.get('alsoKnownAs', []):
                    if aka.lower() == handle_lower:
                        matches.append({'did': did_web, 'username': username})
                        break
        finally:
            session.close()

    if not matches:
        return jsonify({'error': 'Not found'}), 404
    return jsonify({'results': matches})


@routes_bp.route('/auth/follow', methods=['GET'])
def follow_page():
    """Landing page for following a DID. Visitor authenticates here and follow is stored encrypted."""
    target_did    = request.args.get('did', '').strip()
    target_display = request.args.get('display', target_did).strip()
    if not target_did:
        return "Missing 'did' parameter", 400
    return render_template('follow.html',
        target_did=target_did,
        target_display=target_display,
        issuer_url=Config.ISSUER_URL,
    )

