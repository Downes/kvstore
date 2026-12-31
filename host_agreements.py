# host_agreements.py — CList host agreements (DRAFT: /srv/www/clist.mooc.ca/
# docs/host-agreements.md §5.3; not yet part of the service-authentication spec).
#
# A host is this issuer plus the services that name it as home issuer. Hosts
# let each other's users in one way at a time: this host's administrator
# decides which issuers go in `accepts`; other hosts decide whether we go in
# theirs, and we learn it only by reading their documents (`acceptedBy`).
#
# Everything other hosts send us is untrusted. Nothing here ever changes
# `accepts` without an administrator's action (§5.3.3).
import http.client
import json
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from urllib.parse import urlsplit

import jwt
from flask import Blueprint, jsonify, request, make_response
from clist_kvstore_auth import issuer_keys, safe_fetch
from clist_kvstore_auth.safe_fetch import FetchError
from flask_limiter.util import get_remote_address

from config import Config
from extensions import limiter
from utils import canonical_origin

SPEC_KEY = 'https://w3id.org/clist/host-agreements'
SERVICE_AUTH_KEY = 'https://w3id.org/clist/service-auth'
REQUEST_TYP = 'clist-host-request+jwt'
DOCUMENT_PATH = '/.well-known/clist-service.json'

REQUEST_LIFETIME = 600            # longest exp - iat we sign or accept (§5.3.2)
CLOCK_SKEW = 60                   # how far in the future an iat may be
MAX_REQUEST_BYTES = 8 * 1024      # a compact JWS with a 500-char message fits easily
MAX_PENDING = 50                  # cap on pending requests in total (§5.3.2)
PENDING_SECONDS = 30 * 86400      # a pending request expires after 30 days
DECLINE_IGNORE_SECONDS = 30 * 86400  # requests from a declined issuer are ignored this long
RECHECK_SECONDS = 86400           # acceptedBy is re-checked at least daily (§5.3.1)
MAX_NAME = 100                    # same bounds as clist-host-agreements.schema.json
MAX_TYPE = 50
MAX_MESSAGE = 500
MAX_SERVICES = 50                 # services copied from another host's document
MAX_RECHECK_HOSTS = 200

# Replaced in tests; same contracts as safe_fetch.fetch_json and _post_jwt.
fetch = safe_fetch.fetch_json


def _db_path():
    import os
    return os.path.join(Config.DATA_DIR, '_hosts.db')


def _db():
    db = sqlite3.connect(_db_path(), timeout=10)
    db.row_factory = sqlite3.Row
    return db


def init_hosts_db():
    with closing(_db()) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS accepts (
                issuer TEXT PRIMARY KEY, added_at INTEGER NOT NULL, added_by TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pending (
                issuer TEXT PRIMARY KEY, name TEXT, message TEXT,
                received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS declined (
                issuer TEXT PRIMARY KEY, declined_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS seen_jti (
                jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS outgoing (
                issuer TEXT PRIMARY KEY, sent_at INTEGER NOT NULL, sent_by TEXT NOT NULL,
                http_status INTEGER, result TEXT);
            CREATE TABLE IF NOT EXISTS accepted_by (
                issuer TEXT PRIMARY KEY, name TEXT NOT NULL, services TEXT NOT NULL,
                checked_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)


def _purge(db, now):
    # drop what has expired, so limits and lists only count live entries
    db.execute('DELETE FROM pending WHERE expires_at <= ?', (now,))
    db.execute('DELETE FROM seen_jti WHERE expires_at <= ?', (now,))
    db.execute('DELETE FROM declined WHERE declined_at <= ?', (now - DECLINE_IGNORE_SECONDS,))


def _accepts(db):
    return [r['issuer'] for r in db.execute('SELECT issuer FROM accepts ORDER BY issuer')]


def _accepted_by(db):
    return [{'issuer': r['issuer'], 'name': r['name'], 'services': json.loads(r['services'])}
            for r in db.execute('SELECT * FROM accepted_by ORDER BY issuer')]


# --- reading another host's document (§5.3.1) ---

def _origin_of(url):
    """Canonical https origin of a URL with any path, or None."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except (ValueError, TypeError, AttributeError):
        return None
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password:
        return None
    return canonical_origin(f"https://{parts.hostname}" + (f":{port}" if port and port != 443 else ""))


def _clean_name(value, fallback):
    return value if isinstance(value, str) and 0 < len(value) <= MAX_NAME else fallback


def _clean_services(value):
    """Keep only well-formed service entries; drop the rest, never repair them."""
    if not isinstance(value, list):
        return []
    services, seen = [], set()
    for item in value:
        if len(services) >= MAX_SERVICES:
            break
        if not isinstance(item, dict):
            continue
        origin, typ = item.get('origin'), item.get('type')
        if canonical_origin(origin) != origin or not isinstance(typ, str) \
                or not 0 < len(typ) <= MAX_TYPE or (origin, typ) in seen:
            continue
        seen.add((origin, typ))
        services.append({'origin': origin, 'type': typ})
    return services


def read_host_document(issuer):
    """Fetch issuer's host document under the spec's §8 rules and return its
    host-agreements entry, cleaned: {name, requestEndpoint, services, accepts}.
    Raises FetchError if it is missing or malformed."""
    doc = fetch(issuer + DOCUMENT_PATH)
    if doc.get('url') != issuer + DOCUMENT_PATH:
        raise FetchError('document url does not match the host')
    entry = _one_x_entry(doc, SPEC_KEY)
    if entry is None:
        raise FetchError('no host-agreements 1.x entry')
    endpoint = entry.get('requestEndpoint')
    if not isinstance(endpoint, str) or _origin_of(endpoint) != issuer:
        raise FetchError("requestEndpoint is missing or not on the host's origin")
    accepts = entry.get('accepts')
    if not isinstance(accepts, list):
        raise FetchError('accepts is missing')
    return {
        'name': _clean_name(entry.get('name'), urlsplit(issuer).hostname),
        'requestEndpoint': endpoint,
        'services': _clean_services(entry.get('services')),
        'accepts': [a for a in accepts if isinstance(a, str)],
    }


def _one_x_entry(doc, key):
    specs = doc.get('specs')
    entries = specs.get(key) if isinstance(specs, dict) else None
    return next((e for e in entries if isinstance(e, dict) and isinstance(e.get('version'), str)
                 and (e['version'] == '1' or e['version'].startswith('1.')))
                if isinstance(entries, list) else (), None)


def service_accepts(origin, host_issuer, own):
    """Whether the service at `origin` really takes this issuer's users on
    behalf of `host_issuer`: its own service-auth entry (spec §5.1) is open
    to any issuer, or its allowlist names both. A host can list any origin in
    its `services`; this keeps one it doesn't vouch for, or one our users
    can't use, out of our acceptedBy (draft §5.3.1). Fails closed."""
    try:
        doc = fetch(origin + DOCUMENT_PATH)
    except FetchError:
        return False
    if doc.get('url') != origin + DOCUMENT_PATH:
        return False
    entry = _one_x_entry(doc, SERVICE_AUTH_KEY)
    if entry is None:
        return False
    if entry.get('issuerTrust') == 'open':
        return True
    issuers = entry.get('issuers')
    return entry.get('issuerTrust') == 'allowlist' and isinstance(issuers, list) \
        and own in issuers and host_issuer in issuers


def check_issuer_metadata(issuer):
    """Whether issuer's OAuth metadata and keys validate (spec §5.2, §8):
    returns None if so, else a short reason for the administrator."""
    if canonical_origin(issuer) != issuer:
        return 'not a canonical https origin'
    try:
        meta = fetch(f'{issuer}/.well-known/oauth-authorization-server')
        if meta.get('issuer') != issuer:
            return 'its metadata names a different issuer'
        jwks_uri = meta.get('jwks_uri')
        if not isinstance(jwks_uri, str) or _origin_of(jwks_uri) != issuer:
            return "its jwks_uri is missing or not on the issuer's origin"
        keys = fetch(jwks_uri).get('keys')
        if not isinstance(keys, list) or not keys:
            return 'it publishes no keys'
    except FetchError as exc:
        return str(exc)
    return None


# --- sending a request (§5.3.2) ---

def _post_jwt(url, token):
    """POST a compact JWS under the same rules as safe_fetch.fetch_json: https
    only, checked public address pinned for the connection, no redirects, one
    5 s deadline, 64 KiB response cap. Returns (http_status, parsed JSON or None).
    Uses safe_fetch's internal address check and pinned connection — a public
    helper in clist-kvstore-auth would be cleaner (plan doc, stage 4H)."""
    deadline = time.monotonic() + safe_fetch.TIMEOUT
    parts = urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname:
        raise FetchError('only https URLs are used')
    port = parts.port or 443
    address = safe_fetch._checked_address(parts.hostname, port)
    path = (parts.path or '/') + (f'?{parts.query}' if parts.query else '')
    conn = safe_fetch._PinnedHTTPSConnection(parts.hostname, port, address, safe_fetch.TIMEOUT)
    try:
        conn.request('POST', path, body=token.encode('ascii'),
                     headers={'Content-Type': 'application/jwt', 'Accept': 'application/json',
                              'User-Agent': 'kvstore-host-agreements'})
        resp = conn.getresponse()
        body = b''
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError('timed out')
            conn.sock.settimeout(remaining)
            chunk = resp.read1(8192)
            if not chunk:
                break
            body += chunk
            if len(body) > safe_fetch.MAX_BYTES:
                raise FetchError('response too large')
        status = resp.status
    except (OSError, http.client.HTTPException) as exc:
        raise FetchError(f'request failed: {exc.__class__.__name__}') from None
    finally:
        conn.close()
    try:
        data = json.loads(body) if body else None
    except ValueError:
        data = None
    return status, data if isinstance(data, dict) else None


post = _post_jwt


def build_request(audience, name=None, message=None):
    """The signed request this issuer sends to host `audience`."""
    from jwt_utils import sign_host_request
    now = int(time.time())
    claims = {'iss': Config.ISSUER_URL, 'aud': audience, 'iat': now,
              'exp': now + REQUEST_LIFETIME, 'jti': secrets.token_urlsafe(16)}
    if name:
        claims['name'] = name
    if message:
        claims['message'] = message
    return sign_host_request(claims, REQUEST_TYP)


# --- acceptedBy re-check (§5.3.1) ---

_recheck_lock = threading.Lock()


def recheck_accepted_by():
    """Re-read every host that might accept us (current acceptedBy entries,
    hosts we asked, hosts we accept) and keep exactly those whose documents
    list our issuer in `accepts`, with only those of their services that
    confirm it (service_accepts). A host that can't be read is kept until
    its last good check is two re-check periods old."""
    if not _recheck_lock.acquire(blocking=False):
        return False  # already running
    try:
        own = Config.ISSUER_URL
        with closing(_db()) as db:
            candidates = sorted({r[0] for r in db.execute(
                'SELECT issuer FROM accepted_by UNION SELECT issuer FROM outgoing '
                'UNION SELECT issuer FROM accepts')})[:MAX_RECHECK_HOSTS]
        for issuer in candidates:
            if issuer == own:
                continue
            now = int(time.time())
            try:
                host = read_host_document(issuer)
            except FetchError:
                with closing(_db()) as db, db:
                    db.execute('DELETE FROM accepted_by WHERE issuer = ? AND checked_at < ?',
                               (issuer, now - 2 * RECHECK_SECONDS))
                continue
            services = [s for s in host['services'] if service_accepts(s['origin'], issuer, own)] \
                if own in host['accepts'] else []
            with closing(_db()) as db, db:
                if own in host['accepts']:
                    db.execute('INSERT OR REPLACE INTO accepted_by VALUES (?, ?, ?, ?)',
                               (issuer, host['name'], json.dumps(services), now))
                else:
                    db.execute('DELETE FROM accepted_by WHERE issuer = ?', (issuer,))
        with closing(_db()) as db, db:
            db.execute("INSERT OR REPLACE INTO meta VALUES ('last_recheck', ?)",
                       (str(int(time.time())),))
        return True
    finally:
        _recheck_lock.release()


def _last_recheck(db):
    row = db.execute("SELECT value FROM meta WHERE key = 'last_recheck'").fetchone()
    return int(row['value']) if row else 0


def recheck_in_background():
    # The fetches (each host, then each of its services) can take seconds
    # each, so they never run inside a request.
    threading.Thread(target=recheck_accepted_by, daemon=True).start()


def _maybe_recheck(db):
    if time.time() - _last_recheck(db) >= RECHECK_SECONDS and not _recheck_lock.locked():
        recheck_in_background()


# --- routes ---

def _error(status, code, description, retry_after=None):
    resp = make_response(jsonify({'error': code, 'error_description': description}), status)
    resp.headers['Cache-Control'] = 'no-store'
    if retry_after:
        resp.headers['Retry-After'] = str(int(retry_after))
    return resp


def _rate_limited(_limit):
    return _error(429, 'rate_limited', 'Too many requests', retry_after=3600)


def register_host_agreements(app, host_settings, verify_admin):
    """host_settings() returns (name, services) for this host's own document;
    verify_admin() returns (username, error) as for /admin/settings."""
    bp = Blueprint('host_agreements', __name__)

    @bp.get(DOCUMENT_PATH)
    def host_document():
        iss = Config.ISSUER_URL
        name, services = host_settings()
        with closing(_db()) as db:
            accepts, accepted_by = _accepts(db), _accepted_by(db)
            _maybe_recheck(db)
        resp = jsonify({'url': iss + DOCUMENT_PATH, 'specs': {SPEC_KEY: [{
            'version': '1.0',
            'name': name,
            'requestEndpoint': f'{iss}/hosts/requests',
            'services': services,
            'accepts': accepts,
            'acceptedBy': accepted_by,
        }]}})
        # Public and credential-free: any CList may read it. Origins listed in
        # CORS_ORIGIN still get their specific header from the app-wide hook.
        resp.headers['Access-Control-Allow-Origin'] = '*'
        resp.headers['Cache-Control'] = 'public, max-age=300'
        return resp

    @bp.post('/hosts/requests')
    # per client address: remote_addr is the real client because app.py
    # applies ProxyFix for Caddy's X-Forwarded-For
    @limiter.limit('10 per hour', key_func=get_remote_address, on_breach=_rate_limited)
    @limiter.limit('60 per hour', key_func=lambda: 'hosts-requests', on_breach=_rate_limited)
    def receive_request():
        own = Config.ISSUER_URL
        # 1. the request itself: aud, times, jti (§5.3.2 step 1)
        if request.mimetype != 'application/jwt':
            return _error(400, 'invalid_request', 'Content-Type must be application/jwt')
        if (request.content_length or 0) > MAX_REQUEST_BYTES:
            return _error(400, 'invalid_request', 'Request too large')
        raw = request.get_data(cache=False)
        if len(raw) > MAX_REQUEST_BYTES:
            return _error(400, 'invalid_request', 'Request too large')
        try:
            token = raw.decode('ascii').strip()
            header = jwt.get_unverified_header(token)
            claims = jwt.decode(token, options={'verify_signature': False})
        except (UnicodeDecodeError, jwt.PyJWTError):
            return _error(400, 'invalid_request', 'Not a compact JWS')
        if header.get('alg') != 'ES256' or header.get('typ') != REQUEST_TYP \
                or not isinstance(header.get('kid'), str):
            return _error(400, 'invalid_request', 'Wrong JWS header')
        iss, now = claims.get('iss'), int(time.time())
        iat, exp, jti = claims.get('iat'), claims.get('exp'), claims.get('jti')
        name, message = claims.get('name'), claims.get('message')
        if canonical_origin(iss) != iss or iss == own:
            return _error(400, 'invalid_request', 'iss must be another canonical issuer origin')
        if claims.get('aud') != own:
            return _error(400, 'invalid_request', 'aud must be this issuer')
        if not all(isinstance(t, int) and not isinstance(t, bool) for t in (iat, exp)) \
                or not iat < exp <= iat + REQUEST_LIFETIME \
                or exp <= now or iat > now + CLOCK_SKEW:
            return _error(400, 'invalid_request', 'iat/exp missing or out of range')
        if not isinstance(jti, str) or not 0 < len(jti) <= 200:
            return _error(400, 'invalid_request', 'jti missing')
        if name is not None and not (isinstance(name, str) and 0 < len(name) <= MAX_NAME):
            return _error(400, 'invalid_request', 'name must be 1-100 characters')
        if message is not None and not (isinstance(message, str) and len(message) <= MAX_MESSAGE):
            return _error(400, 'invalid_request', 'message must be at most 500 characters')
        with closing(_db()) as db:
            if db.execute('SELECT 1 FROM seen_jti WHERE jti = ? AND expires_at > ?',
                          (jti, now)).fetchone():
                return _error(400, 'invalid_request', 'jti already used')

        # 2. the requester's metadata and keys, then the signature (step 2)
        try:
            key = issuer_keys.signing_key('service', iss, header['kid'])
            jwt.decode(token, key, algorithms=['ES256'], audience=own, issuer=iss,
                       options={'require': ['iss', 'aud', 'iat', 'exp', 'jti']})
        except (FetchError, issuer_keys.UnknownKey, jwt.PyJWTError):
            return _error(401, 'invalid_signature', "Signature or issuer metadata didn't verify")

        with closing(_db()) as db, db:
            _purge(db, now)
            db.execute('INSERT OR IGNORE INTO seen_jti VALUES (?, ?)', (jti, exp))
            if db.execute('SELECT 1 FROM accepts WHERE issuer = ?', (iss,)).fetchone():
                return jsonify({'status': 'accepted'}), 200
            if db.execute('SELECT 1 FROM declined WHERE issuer = ?', (iss,)).fetchone():
                # declining is silent (§5.3.3): look the same as a stored request
                return jsonify({'status': 'pending'}), 202
            # 3. limits (step 3). A repeat request replaces the pending one's
            # name and message but keeps its expiry, so it can fix a typo but
            # not stay pending forever; it answers exactly like a first one,
            # or the difference would tell a declined host it was declined.
            if db.execute('UPDATE pending SET name = ?, message = ? WHERE issuer = ?',
                          (name, message, iss)).rowcount:
                return jsonify({'status': 'pending'}), 202
            if db.execute('SELECT COUNT(*) FROM pending').fetchone()[0] >= MAX_PENDING:
                return _error(429, 'rate_limited', 'Too many pending requests', retry_after=86400)
            # 4. store as pending (step 4)
            db.execute('INSERT INTO pending VALUES (?, ?, ?, ?, ?)',
                       (iss, name, message, now, now + PENDING_SECONDS))
        return jsonify({'status': 'pending'}), 202

    # --- administrator API (§5.3.3); every route admin-only ---

    def admin_issuer(source):
        username, err = verify_admin()
        if err:
            return None, None, (jsonify(err[0]), err[1])
        issuer = source.get('issuer') if source else None
        if not issuer or canonical_origin(issuer) != issuer or issuer == Config.ISSUER_URL:
            return username, None, (jsonify({'error': 'issuer must be another canonical https origin'}), 400)
        return username, issuer, None

    @bp.get('/admin/hosts')
    def admin_list():
        _, err = verify_admin()
        if err:
            return jsonify(err[0]), err[1]
        now = int(time.time())
        with closing(_db()) as db, db:
            _purge(db, now)
            _maybe_recheck(db)
            return jsonify({
                'issuer': Config.ISSUER_URL,
                'accepts': [dict(r) for r in db.execute('SELECT * FROM accepts ORDER BY issuer')],
                'pending': [dict(r) for r in db.execute('SELECT * FROM pending ORDER BY received_at')],
                'declined': [dict(r) for r in db.execute('SELECT * FROM declined ORDER BY issuer')],
                'outgoing': [dict(r) for r in db.execute('SELECT * FROM outgoing ORDER BY sent_at')],
                'acceptedBy': _accepted_by(db),
                'lastRecheck': _last_recheck(db) or None,
            })

    @bp.get('/admin/hosts/inspect')
    def admin_inspect():
        # what the administrator sees before deciding (§5.3.3): fetched now
        _, issuer, err = admin_issuer(request.args)
        if err:
            return err
        problem = check_issuer_metadata(issuer)
        host, host_error = None, None
        try:
            doc = read_host_document(issuer)
            host = {'name': doc['name'], 'services': doc['services'],
                    'acceptsUs': Config.ISSUER_URL in doc['accepts']}
        except FetchError as exc:
            host_error = str(exc)
        return jsonify({'issuer': issuer, 'metadataValid': problem is None,
                        'metadataError': problem, 'host': host, 'hostError': host_error})

    def offer_back(db, issuer):
        # approving MUST offer a request in return; it never sends one by itself
        return {'issuer': issuer,
                'alreadyAcceptsUs': bool(db.execute(
                    'SELECT 1 FROM accepted_by WHERE issuer = ?', (issuer,)).fetchone()),
                'alreadyAsked': bool(db.execute(
                    'SELECT 1 FROM outgoing WHERE issuer = ?', (issuer,)).fetchone())}

    @bp.post('/admin/hosts/approve')
    def admin_approve():
        username, issuer, err = admin_issuer(request.get_json(silent=True))
        if err:
            return err
        with closing(_db()) as db, db:
            _purge(db, int(time.time()))
            if not db.execute('SELECT 1 FROM pending WHERE issuer = ?', (issuer,)).fetchone():
                return jsonify({'error': 'no pending request from that issuer'}), 404
            db.execute('DELETE FROM pending WHERE issuer = ?', (issuer,))
            db.execute('DELETE FROM declined WHERE issuer = ?', (issuer,))
            db.execute('INSERT OR REPLACE INTO accepts VALUES (?, ?, ?)',
                       (issuer, int(time.time()), username))
            return jsonify({'status': 'accepted', 'offerRequest': offer_back(db, issuer)})

    @bp.post('/admin/hosts/decline')
    def admin_decline():
        _, issuer, err = admin_issuer(request.get_json(silent=True))
        if err:
            return err
        with closing(_db()) as db, db:
            if not db.execute('DELETE FROM pending WHERE issuer = ?', (issuer,)).rowcount:
                return jsonify({'error': 'no pending request from that issuer'}), 404
            db.execute('INSERT OR REPLACE INTO declined VALUES (?, ?)', (issuer, int(time.time())))
        return jsonify({'status': 'declined'})

    @bp.post('/admin/hosts/accepts')
    def admin_add():
        # direct add without a request, once the issuer's metadata validates
        username, issuer, err = admin_issuer(request.get_json(silent=True))
        if err:
            return err
        problem = check_issuer_metadata(issuer)
        if problem:
            return jsonify({'error': f'issuer metadata does not validate: {problem}'}), 422
        with closing(_db()) as db, db:
            db.execute('DELETE FROM pending WHERE issuer = ?', (issuer,))
            db.execute('DELETE FROM declined WHERE issuer = ?', (issuer,))
            db.execute('INSERT OR REPLACE INTO accepts VALUES (?, ?, ?)',
                       (issuer, int(time.time()), username))
            return jsonify({'status': 'accepted', 'offerRequest': offer_back(db, issuer)})

    @bp.delete('/admin/hosts/accepts')
    def admin_remove():
        _, issuer, err = admin_issuer(request.args)
        if err:
            return err
        with closing(_db()) as db, db:
            removed = db.execute('DELETE FROM accepts WHERE issuer = ?', (issuer,)).rowcount
        return jsonify({'status': 'removed' if removed else 'not_accepted'})

    @bp.post('/admin/hosts/send')
    def admin_send():
        username, issuer, err = admin_issuer(request.get_json(silent=True))
        if err:
            return err
        message = (request.get_json(silent=True) or {}).get('message') or None
        if message is not None and not (isinstance(message, str) and len(message) <= MAX_MESSAGE):
            return jsonify({'error': 'message must be at most 500 characters'}), 400
        try:
            host = read_host_document(issuer)
            name, _ = host_settings()
            status, body = post(host['requestEndpoint'],
                                build_request(issuer, name=name, message=message))
        except FetchError as exc:
            return jsonify({'error': f'could not reach that host: {exc}'}), 502
        result = body.get('status') if body and isinstance(body.get('status'), str) else \
            (body.get('error') if body and isinstance(body.get('error'), str) else None)
        with closing(_db()) as db, db:
            db.execute('INSERT OR REPLACE INTO outgoing VALUES (?, ?, ?, ?, ?)',
                       (issuer, int(time.time()), username, status, result))
        return jsonify({'issuer': issuer, 'httpStatus': status, 'result': result})

    @bp.post('/admin/hosts/recheck')
    def admin_recheck():
        _, err = verify_admin()
        if err:
            return jsonify(err[0]), err[1]
        if _recheck_lock.locked():
            return jsonify({'status': 'running'}), 202
        recheck_in_background()
        return jsonify({'status': 'started'}), 202

    app.register_blueprint(bp)
