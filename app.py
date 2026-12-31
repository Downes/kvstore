# app.py — Flask application factory for kvstore JSON API
import json
import logging
import os
import sqlite3
from datetime import datetime
from urllib.parse import urlparse
from flask import Flask, request, jsonify, g
from werkzeug.middleware.proxy_fix import ProxyFix
from config import Config
from auth import auth_bp
from routes import routes_bp
from extensions import limiter
from utils import canonical_origin
from clist_server_admin.sqlite import (
    SettingField, init_settings_table, get_setting, register_admin_settings_routes, is_admin,
    ADMIN_USERNAMES,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# Generic admin-editable runtime settings (clist-server-admin pip package,
# pinned by commit SHA in requirements.txt — see /srv/shared/clist-server-admin).
# kvstore has no shared/global DB otherwise (every other table is per-user,
# see db_utils.py) — this is its own small dedicated sqlite file, same
# convention pastebin/survey use for their app_settings table.
SETTINGS_DB_PATH = os.path.join(Config.DATA_DIR, "_settings.db")


def _validate_url(value):
    # Blank means this server offers no such service; CList then leaves it out.
    if value == "":
        return None
    parsed = urlparse(value)
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        return "must be a valid http(s) URL"
    return None


def _validate_orcid_client_ids(value):
    """ORCID_CLIENT_IDS is a JSON object mapping each CList hostname to its
    public ORCID client ID; CList picks the entry for location.hostname."""
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return "must be a JSON object, e.g. {\"clist.example.org\": \"APP-...\"}"
    if not isinstance(parsed, dict) or not all(
        isinstance(k, str) and k and isinstance(v, str) for k, v in parsed.items()
    ):
        return "must be a JSON object of hostname -> client ID strings"
    return None


def _validate_host_name(value):
    # Same bound as clist-host-agreements.schema.json's name; blank means hostname.
    if len(value) > 100:
        return "must be at most 100 characters"
    return None


# Hosts the Admin "Host agreements" panel suggests asking (draft
# docs/host-agreements.md §5.3.6): several, so no one host becomes central.
_SUGGESTED_HOSTS_DEFAULT = ("https://kvstore.mooc.ca,https://kvstore.downes.ca,"
                            "https://kvstore.fallacies.ca")
_SUGGESTED_HOSTS_MAX = 20


def _parse_suggested_hosts(value):
    """Splits the comma-separated SUGGESTED_HOSTS setting into a list of
    origins; returns (hosts, error). Blank means no suggestions."""
    hosts = [h.strip() for h in (value or "").split(",") if h.strip()]
    if len(hosts) > _SUGGESTED_HOSTS_MAX:
        return [], f"must list at most {_SUGGESTED_HOSTS_MAX} hosts"
    for host in hosts:
        if canonical_origin(host) != host:
            return [], f"{host!r} must be a plain https address, e.g. https://kvstore.example.org"
    return hosts, None


def _validate_suggested_hosts(value):
    return _parse_suggested_hosts(value)[1]


# The stock ORCID client IDs this CList install shipped with in defaults.js
# (public application identifiers, not secrets). Other installs register
# their own and replace this from Admin -> KVStore.
_ORCID_CLIENT_IDS_DEFAULT = json.dumps({
    "clist.mooc.ca": "APP-NUH7R6B99S9SWU27",
    "localhost.mooc.ca": "APP-NUH7R6B99S9SWU27",
    "localhost": "APP-NUH7R6B99S9SWU27",
    "127.0.0.1": "APP-NUH7R6B99S9SWU27",
})


SETTINGS_SCHEMA = [
    SettingField(
        key="ENABLED", label="Enabled", type="boolean", sensitive=False, validate=None,
        help="Cosmetic status flag only — kvstore has no kill-switch wired to this "
             "field (disabling it would break login for every CList user, unlike "
             "the other apps in this list). Kept for display consistency with the "
             "App Settings panel.",
    ),
    SettingField(
        key="DEFAULT_LOCALRSS", label="Default LocalRSS", type="url", sensitive=False, validate=_validate_url,
        help="Remote LocalRSS instance CList falls back to for logged-out visitors "
             "and accounts with no LocalRSS service URL of their own. Written to "
             "the paired CList install's defaults.js (window.CList.defaults.LOCALRSS) "
             "— never put a sensitive value in this field.",
    ),
    SettingField(
        key="DEFAULT_PASTEBIN", label="Default Pastebin", type="url", sensitive=False, validate=_validate_url,
        help="Written to the paired CList install's defaults.js (window.CList.defaults.PASTEBIN).",
    ),
    SettingField(
        key="DEFAULT_SURVEY", label="Default Survey", type="url", sensitive=False, validate=_validate_url,
        help="Written to the paired CList install's defaults.js (window.CList.defaults.SURVEY).",
    ),
    SettingField(
        key="DEFAULT_ANNOTATIONS", label="Default Annotations", type="url", sensitive=False, validate=_validate_url,
        help="Written to the paired CList install's defaults.js (window.CList.defaults.ANNOTATIONS).",
    ),
    SettingField(
        key="DEFAULT_COLLAB", label="Default Collab", type="url", sensitive=False, validate=_validate_url,
        help="Written to the paired CList install's defaults.js (window.CList.defaults.COLLAB).",
    ),
    SettingField(
        key="DEFAULT_DISCUSSIONS", label="Default Discussions", type="url", sensitive=False, validate=_validate_url,
        help="Written to the paired CList install's defaults.js (window.CList.defaults.DISCUSSIONS).",
    ),
    SettingField(
        key="DISCUSSIONS_PARTICIPANT_LEASES",
        label="Discussions participant leases",
        type="boolean", sensitive=False, validate=None,
        help="On: CList Chat uses the newer Discussions "
             "participant-lease routes (/api/discussions/p2p, "
             "lease refresh). Off: the older heartbeat and "
             "/api/discussions route. Turn off only if the "
             "Discussions server is older than lease support "
             "(Discussions 0bdb485). Written to defaults.js "
             "(window.CList.defaults.DISCUSSIONS_PARTICIPANT_LEASES).",
    ),
    SettingField(
        key="DEFAULT_PROXYP", label="Default Proxyp", type="url", sensitive=False, validate=_validate_url,
        help="Written to the paired CList install's defaults.js (window.CList.defaults.PROXYP). "
             "Proxyp has its own separate ENABLED/ACCESS_KEY settings for unauthenticated "
             "access — see /srv/apps/proxyp/CLAUDE.md — unrelated to this base URL.",
    ),
    SettingField(
        key="DEFAULT_PWS", label="Default PWS", type="url", sensitive=False, validate=_validate_url,
        help="Written to the paired CList install's defaults.js (window.CList.defaults.PWS).",
    ),
    SettingField(
        key="DEFAULT_SERVER_STATUS", label="Default Server Status", type="url", sensitive=False, validate=_validate_url,
        help="Admin-only server monitoring API behind CList's Admin \"Server\" view. Written to "
             "the paired CList install's defaults.js (window.CList.defaults.SERVER_STATUS).",
    ),
    SettingField(
        key="DEFAULT_LATEX_COMPILE", label="Default LaTeX Compile",
        type="url", sensitive=False, validate=_validate_url,
        help="PDF compile service used by CList's LaTeX and Collab "
             "editors. Written to the paired CList install's "
             "defaults.js (window.CList.defaults.LATEX_COMPILE).",
    ),
    SettingField(
        key="DEFAULT_DISCORD_BRIDGE", label="Default Discord Bridge",
        type="url", sensitive=False, validate=_validate_url,
        help="Bridge CList uses to post to and read from Discord "
             "channels. Written to the paired CList install's "
             "defaults.js (window.CList.defaults.DISCORD_BRIDGE).",
    ),
    SettingField(
        key="HOST_NAME", label="Host name", type="text", sensitive=False,
        validate=_validate_host_name,
        help="Display name other CList hosts see for this host in host agreements "
             "(/.well-known/clist-service.json). Blank uses this server's hostname.",
    ),
    SettingField(
        key="SUGGESTED_HOSTS", label="Suggested hosts", type="text", sensitive=False,
        validate=_validate_suggested_hosts,
        help="Comma-separated kvstore addresses (e.g. https://kvstore.example.org) "
             "that Admin -> Host agreements suggests asking for an agreement. "
             "Suggestions only: nothing is sent until an admin asks. This host "
             "itself is never shown. Written to the paired CList install's "
             "defaults.js (window.CList.defaults.SUGGESTED_HOSTS).",
    ),
    SettingField(
        key="ORCID_CLIENT_IDS", label="ORCID client IDs (JSON)", type="text", sensitive=False,
        validate=_validate_orcid_client_ids,
        help="JSON object mapping each CList hostname to its public ORCID client ID, e.g. "
             "{\"clist.example.org\": \"APP-...\"}. Public identifiers, not secrets. Written to "
             "the paired CList install's defaults.js (window.CList.defaults.ORCID_CLIENT_IDS).",
    ),
]

SETTINGS_DEFAULTS = {
    "ENABLED": "true",
    "DEFAULT_LOCALRSS": os.environ.get("DEFAULT_LOCALRSS", "https://localrss.downes.ca"),
    "DEFAULT_PASTEBIN": os.environ.get("DEFAULT_PASTEBIN", "https://pastebin.mooc.ca"),
    "DEFAULT_SURVEY": os.environ.get("DEFAULT_SURVEY", "https://survey.mooc.ca"),
    "DEFAULT_ANNOTATIONS": os.environ.get("DEFAULT_ANNOTATIONS", "https://annotations.mooc.ca"),
    "DEFAULT_COLLAB": os.environ.get("DEFAULT_COLLAB", "https://collab.mooc.ca"),
    "DEFAULT_DISCUSSIONS": os.environ.get("DEFAULT_DISCUSSIONS", "https://discussions.mooc.ca"),
    "DISCUSSIONS_PARTICIPANT_LEASES": os.environ.get(
        "DISCUSSIONS_PARTICIPANT_LEASES", "true"),
    "DEFAULT_PROXYP": os.environ.get("DEFAULT_PROXYP", "https://proxyp.mooc.ca"),
    "DEFAULT_PWS": os.environ.get("DEFAULT_PWS", "https://pws.mooc.ca"),
    "DEFAULT_SERVER_STATUS": os.environ.get("DEFAULT_SERVER_STATUS", "https://status.mooc.ca"),
    "DEFAULT_LATEX_COMPILE": os.environ.get(
        "DEFAULT_LATEX_COMPILE", "https://texcompile.mooc.ca"),
    "DEFAULT_DISCORD_BRIDGE": os.environ.get(
        "DEFAULT_DISCORD_BRIDGE", "https://discord.mooc.ca"),
    "HOST_NAME": os.environ.get("HOST_NAME", ""),
    "SUGGESTED_HOSTS": os.environ.get("SUGGESTED_HOSTS", _SUGGESTED_HOSTS_DEFAULT),
    "ORCID_CLIENT_IDS": _ORCID_CLIENT_IDS_DEFAULT,
}

# This host's own services as listed in its host-agreements document (draft
# docs/host-agreements.md §5.3.1): each DEFAULT_* setting and the CList account
# type that uses it. Proxyp, Server Status, LaTeX Compile and Discord Bridge have
# no account type of their own, so they are not offered to other hosts' users.
HOST_SERVICE_TYPES = {
    "DEFAULT_PASTEBIN": "CListBin",
    "DEFAULT_SURVEY": "Survey",
    "DEFAULT_ANNOTATIONS": "Annotate",
    "DEFAULT_COLLAB": "Collab",
    "DEFAULT_DISCUSSIONS": "Discussions",
    "DEFAULT_LOCALRSS": "LOCALRSS",
    "DEFAULT_PWS": "PWS",
}

# Maps each DEFAULT_* setting to its property name in the paired CList
# install's defaults.js (window.CList.defaults.<name> — see
# /srv/www/clist.mooc.ca/defaults.js).
DEFAULTS_JS_KEYS = {
    "DEFAULT_LOCALRSS": "LOCALRSS",
    "DEFAULT_PASTEBIN": "PASTEBIN",
    "DEFAULT_SURVEY": "SURVEY",
    "DEFAULT_ANNOTATIONS": "ANNOTATIONS",
    "DEFAULT_COLLAB": "COLLAB",
    "DEFAULT_DISCUSSIONS": "DISCUSSIONS",
    "DEFAULT_PROXYP": "PROXYP",
    "DEFAULT_PWS": "PWS",
    "DEFAULT_SERVER_STATUS": "SERVER_STATUS",
    "DEFAULT_LATEX_COMPILE": "LATEX_COMPILE",
    "DEFAULT_DISCORD_BRIDGE": "DISCORD_BRIDGE",
}


def _write_defaults_js():
    """Regenerates the paired CList install's defaults.js from the current
    settings (DB override, falling back to the .env-sourced SETTINGS_DEFAULTS).
    No-op if this instance has no paired CList install (CLIST_STATIC_DIR unset)
    — e.g. kvstore2, which is an alternate backend for the same clist.mooc.ca
    install kvstore already writes to, not a second CList install of its own."""
    if not Config.CLIST_STATIC_DIR:
        return
    db = sqlite3.connect(SETTINGS_DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        values = {
            js_key: get_setting(db, setting_key, default=SETTINGS_DEFAULTS[setting_key])
            for setting_key, js_key in DEFAULTS_JS_KEYS.items()
        }
        orcid_raw = get_setting(db, "ORCID_CLIENT_IDS", default=SETTINGS_DEFAULTS["ORCID_CLIENT_IDS"])
        leases_raw = get_setting(
            db, "DISCUSSIONS_PARTICIPANT_LEASES",
            default=SETTINGS_DEFAULTS["DISCUSSIONS_PARTICIPANT_LEASES"])
        suggested_raw = get_setting(
            db, "SUGGESTED_HOSTS", default=SETTINGS_DEFAULTS["SUGGESTED_HOSTS"])
    finally:
        db.close()

    # A stored value was validated on save, but never let a bad one break defaults.js:
    # fall back to the stock map rather than writing invalid JavaScript.
    if _validate_orcid_client_ids(orcid_raw):
        orcid_raw = SETTINGS_DEFAULTS["ORCID_CLIENT_IDS"]
    orcid_ids = json.loads(orcid_raw)

    # Chat switches between the newer participant-lease routes
    # and the older heartbeat on this flag; "false" means off,
    # matching how every other boolean admin setting is read.
    # Written as a real JS boolean because CList checks === true.
    leases_on = leases_raw != "false"

    # A bad value (e.g. a malformed SUGGESTED_HOSTS in .env, which skips
    # validation) means no suggestions rather than a broken defaults.js.
    suggested_hosts = _parse_suggested_hosts(suggested_raw)[0]

    # Warn anyone (human or AI) who opens defaults.js that hand edits
    # are lost: the header has to come from here, since this function
    # rewrites the whole file.
    lines = [
        "// GENERATED FILE: DO NOT EDIT BY HAND (people or AI assistants).",
        "// kvstore rewrites this whole file on every container start and",
        "// every save in Admin -> KVStore, so any line added here directly",
        "// is silently lost. To add or change a value: add a setting to",
        "// SETTINGS_SCHEMA / SETTINGS_DEFAULTS and write it in",
        "// _write_defaults_js() in kvstore's app.py",
        "// (/srv/apps/kvstore/app.py, github.com/Downes/kvstore).",
        "window.CList = window.CList || {};",
        "window.CList.defaults = {",
    ]
    lines.append("    // Public application identifiers, not secrets. Other hosts configure their own.")
    lines.append(f"    ORCID_CLIENT_IDS: {json.dumps(orcid_ids)},")
    # This kvstore's own public address (its JWT issuer), so the paired CList
    # install can offer it as the default account server without a hardcoded URL.
    lines.append(f"    KVSTORE: {json.dumps(Config.ISSUER_URL)},")
    # Who may see App Settings in CList. Display only: every server still
    # checks its own ADMIN_USERNAMES before accepting a settings change.
    lines.append(f"    ADMIN_USERNAMES: {json.dumps(sorted(ADMIN_USERNAMES))},")
    lines +=[f"    {js_key}: {json.dumps(value)}," for js_key, value in values.items()]
    lines.append(
        f"    DISCUSSIONS_PARTICIPANT_LEASES: {json.dumps(leases_on)},")
    lines.append(f"    SUGGESTED_HOSTS: {json.dumps(suggested_hosts)},")
    lines.append("};\n")

    path = os.path.join(Config.CLIST_STATIC_DIR, "defaults.js")
    tmp_path = path + ".tmp"
    with open(tmp_path, "w") as f:
        f.write("\n".join(lines))
    os.replace(tmp_path, path)


def get_settings_db():
    if "settings_db" not in g:
        g.settings_db = sqlite3.connect(SETTINGS_DB_PATH)
        g.settings_db.row_factory = sqlite3.Row
    return g.settings_db


def _init_settings_db():
    os.makedirs(Config.DATA_DIR, exist_ok=True)
    db = sqlite3.connect(SETTINGS_DB_PATH)
    init_settings_table(db)
    db.close()


def _verify_admin_token():
    """Adapter for register_admin_settings_routes's (username, err) contract.
    kvstore is the token issuer itself, so no remote JWKS fetch is needed —
    this mirrors the existing Bearer-token verification in auth.py's
    verify()/register_did() directly, then gates on ADMIN_USERNAMES."""
    from jwt_utils import is_jwt, verify_jwt
    from utils import parse_token, hash_token
    from db_utils import get_user_session
    from models_user_kv import User

    auth_header = request.headers.get('Authorization', '')
    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return None, ({'error': 'Authorization header required'}, 401)
    token_str = parts[1]

    if is_jwt(token_str):
        username = verify_jwt(token_str)
        if not username:
            return None, ({'error': 'Invalid or expired token'}, 401)
    else:
        username, raw_token = parse_token(token_str)
        if not username:
            return None, ({'error': 'Malformed token'}, 401)
        session = get_user_session(username)
        try:
            user = session.query(User).filter_by(username=username).first()
            if not user or user.api_token_hash != hash_token(raw_token):
                return None, ({'error': 'Invalid token'}, 401)
            if user.token_expires and user.token_expires < datetime.utcnow():
                return None, ({'error': 'Token expired'}, 401)
        finally:
            session.close()

    if not is_admin(username):
        return None, ({'error': 'Forbidden'}, 403)
    return username, None


def _host_settings():
    """(name, services) for this host's host-agreements document, from the same
    admin settings that write defaults.js. Blank or non-https URLs are left out,
    since another host's users could not reach them as services anyway."""
    from host_agreements import _origin_of
    db = sqlite3.connect(SETTINGS_DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        name = get_setting(db, "HOST_NAME", default=SETTINGS_DEFAULTS["HOST_NAME"])
        urls = {key: get_setting(db, key, default=SETTINGS_DEFAULTS[key])
                for key in HOST_SERVICE_TYPES}
    finally:
        db.close()
    services = []
    for key, account_type in HOST_SERVICE_TYPES.items():
        origin = _origin_of(urls[key]) if urls[key] else None
        if origin and {"origin": origin, "type": account_type} not in services:
            services.append({"origin": origin, "type": account_type})
    if not name or len(name) > 100:
        name = urlparse(Config.ISSUER_URL).hostname
    return name, services


def create_app():
    Config.validate()

    app = Flask(__name__)
    app.config['SECRET_KEY'] = Config.SECRET_KEY

    # Every request arrives through Caddy, so remote_addr is Caddy's container
    # address and every per-address rate limit was one shared limit. Caddy
    # (no trusted_proxies configured) discards any X-Forwarded-For the client
    # sent and writes the real address, so trust exactly one hop of it.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

    limiter.init_app(app)

    # Explicit CORS — flask-cors doesn't reliably intercept Flask's automatic OPTIONS
    # responses for blueprint routes, so we handle it directly here.
    @app.after_request
    def cors_headers(response):
        origin = request.headers.get('Origin', '')
        if origin in Config.CORS_ORIGIN:
            response.headers['Access-Control-Allow-Origin'] = origin
            response.headers['Access-Control-Allow-Credentials'] = 'true'
            if request.method == 'OPTIONS':
                response.headers['Access-Control-Allow-Methods'] = 'GET, POST, DELETE, OPTIONS'
                response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
        return response

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(routes_bp)

    @app.route('/health')
    def health():
        return {'status': 'ok'}

    @app.route('/.well-known/jwks.json')
    def jwks():
        from jwt_utils import get_jwks
        return jsonify(get_jwks())

    @app.route('/.well-known/oauth-authorization-server')
    def oauth_metadata():
        # RFC 8414 issuer metadata (CList service-authentication spec §5.2).
        # Generated from ISSUER_URL so every endpoint is on the issuer's own origin.
        from auth import TOKEN_EXCHANGE_GRANT
        iss = Config.ISSUER_URL
        return jsonify({
            'issuer': iss,
            'token_endpoint': f'{iss}/auth/token',
            'jwks_uri': f'{iss}/.well-known/jwks.json',
            'revocation_endpoint': f'{iss}/auth/revoke',
            'grant_types_supported': [TOKEN_EXCHANGE_GRANT],
            'token_endpoint_auth_methods_supported': ['none'],
            'revocation_endpoint_auth_methods_supported': ['none'],
        })

    _init_settings_db()
    _write_defaults_js()  # keep defaults.js in sync with the DB on every start/restart

    @app.teardown_appcontext
    def close_settings_db(e=None):
        db = g.pop("settings_db", None)
        if db:
            db.close()

    register_admin_settings_routes(app, SETTINGS_SCHEMA, get_settings_db, _verify_admin_token, SETTINGS_DEFAULTS)

    # Host agreements with other CList hosts (draft docs/host-agreements.md).
    from host_agreements import init_hosts_db, register_host_agreements
    init_hosts_db()
    register_host_agreements(app, _host_settings, _verify_admin_token)

    @app.after_request
    def _regenerate_defaults_js(response):
        # register_admin_settings_routes owns PUT /admin/settings's handler and
        # commit — this just reacts to a successful save by rewriting defaults.js.
        if request.path == '/admin/settings' and request.method == 'PUT' and response.status_code == 200:
            _write_defaults_js()
        return response

    return app


app = create_app()

if __name__ == '__main__':
    app.run(debug=False)
