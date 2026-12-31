# kvstore (/srv/apps/kvstore)

## Overview
Flask JSON API — per-user encrypted credential store and identity provider.
No HTML, no sessions, no server-side knowledge of encryption keys.
Acts as a federated identity provider: issues signed JWTs that any remote app
can verify locally without calling back to kvstore.

## Container
- Name: kvstore  Port: 5000 (internal only)
- Domain: kvstore.mooc.ca — LIVE, HTTPS via Caddy

## IMPORTANT: Two instances share this code
A second instance runs from `/srv/apps/kvstore2/` (domain: kvstore.downes.ca).
Its `docker-compose.yml` builds from `../kvstore` — this directory.
**Any time you rebuild or update kvstore, you must also rebuild kvstore2:**
```bash
cd /srv/apps/kvstore  && docker compose up -d --build
cd /srv/apps/kvstore2 && docker compose up -d --build
```
**Exception: the `defaults.js` write-back feature (below) is kvstore-only.** It activates
purely because `CLIST_STATIC_DIR` is set in kvstore's `.env` and unset in kvstore2's — no
code branches on which instance it is. kvstore2 is an alternate backend for the same
clist.mooc.ca install kvstore already writes to, not a second CList install of its own.

## Network
- web (external) — shared with other apps

## Volumes
- `kvstore_data` (named volume) — per-user SQLite DBs and `_settings.db`, mounted at `/data`
- `/srv/www/clist.mooc.ca:/clist_static` (bind mount) — gives this container filesystem
  write access to CList's static directory, so it can rewrite `defaults.js` on disk
  (see "Admin settings" below). Covers the whole directory, not just `defaults.js`,
  because the atomic write (`os.replace()` of a temp file) requires the temp file and
  target to share a directory. kvstore2 does **not** have this mount.

## CORS
Handled entirely in the Caddyfile (NOT flask-cors). flask-cors fails to inject headers
into Flask's automatic OPTIONS responses for blueprint routes. See /srv/proxy/Caddyfile
and /srv/shared/setup-notes.md for the standard pattern.

## Auth design (v0.3 — JWT federation)
See AUTH.md for the full authentication design and remote integration guide.

Client derives two keys from password + username:
- encKey   = PBKDF2(password, username+"_enc",  100k iters) — stays in browser, never sent
- authHash = PBKDF2(password, username+"_auth", 100k iters) — sent to server on login/register

Server stores bcrypt(authHash). Server NEVER sees the raw password or encKey.
On login: server issues a signed **ES256 JWT** (30-day expiry).
The JWT `iss` claim is set to `ISSUER_URL` (e.g. `https://kvstore.mooc.ca`).
Remote apps verify the JWT locally by fetching `<iss>/.well-known/jwks.json`.

Opaque tokens (`username:hex32`, SHA-256 hashed in DB) are still accepted for
backwards compatibility with existing CList/proxyp sessions but are no longer issued.

## JWKS endpoint
`GET /.well-known/jwks.json` — public, no auth required.
Returns the EC P-256 public key, with a `kid` derived deterministically from
the public key itself (SHA-256 of x||y, truncated) — added 2026-10-23.
Required for `PyJWKClient`-style local JWKS verification: it filters out any
JWK lacking a `kid`, and matching a token to a key also requires the token's
own header to carry a `kid`, so `issue_jwt()` sets the same value in the JWT
header. Only one key exists today — see /srv/TODO.md "kvstore JWT
signing-key rotation" for what's needed to support rotation. Private key
persisted to `/data/jwk_private.pem`.

## Service tokens (CList service-authentication spec, added 2026-12-30)
Spec: /srv/www/clist.mooc.ca/docs/service-authentication.md. Progress:
/srv/shared/clist-private/service-auth-implementation-plan.md.
- `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata built from
  `ISSUER_URL`, which must be a canonical https origin or startup fails.
- `POST /auth/token` — RFC 8693 token exchange: a live session JWT plus exactly one
  `resource` (a service's canonical origin, not this issuer) gives a 600-second
  ES256 service token (`typ` `at+jwt`, single-string `aud`, `jti`, `client_id`).
  Rate limits: 30/min per user, 60/min per address.
- `POST /auth/revoke` — RFC 7009. Session JWTs are revoked by SHA-256 hash in the
  per-user `revoked_tokens` table until they expire; legacy opaque tokens by
  clearing their stored hash. Service tokens get `unsupported_token_type`.
- `verify_jwt()` refuses service tokens and revoked session tokens, so every issuer
  route (KV, /auth/verify, /auth/did, admin settings) accepts only live session tokens.
  Services verifying session JWTs locally via JWKS don't see revocation.
- Login and token responses carry `Cache-Control: no-store`.
- Session lifetime is still 30 days; the spec's 24 h idle / 7-day cap is deferred.
- Tests: `tests/test_issuer.py` (unittest), run in a throwaway container — see the
  file header for the command. Never point `DATA_DIR` at the live volume.

## Host agreements (DRAFT, stage 4 H2, added 2026-12-31)
Draft: /srv/www/clist.mooc.ca/docs/host-agreements.md (§5.3; NOT yet part of the
spec — never fold it into service-authentication.md without agreement). Code:
`host_agreements.py`, registered from `create_app()`.
- `GET /.well-known/clist-service.json` — this issuer's host document: `name`
  (admin setting `HOST_NAME`, falling back to the ISSUER_URL hostname),
  `requestEndpoint`, `services` (the `DEFAULT_*` service URLs mapped to CList
  account types by `HOST_SERVICE_TYPES` in app.py — https only; proxyp, server
  status, LaTeX, Discord excluded), `accepts`, `acceptedBy`. Public, ACAO `*`.
- `POST /hosts/requests` — signed `application/jwt` request from another host;
  limits 10/hour per address, 60/hour total, 50 pending. Repeat requests from a
  pending issuer update name/message (expiry kept) and answer 202 exactly like
  a first or declined request, so a decline stays silent.
- Admin (same admin check as /admin/settings): `GET /admin/hosts`,
  `GET /admin/hosts/inspect?issuer=`, `POST /admin/hosts/approve|decline|send|recheck`,
  `POST`/`DELETE /admin/hosts/accepts`. Nothing changes `accepts` without an admin.
- `acceptedBy` is rebuilt in a background thread at most daily (lazily, when the
  document or admin list is read): only hosts we accept or asked are checked, and
  only their services whose own service-auth entry is `open` or lists both that
  host and us are kept.
- State: `/data/_hosts.db` (separate from `_settings.db`).
- Outbound fetches/POSTs go through clist-kvstore-auth's safe_fetch (§8 rules).
  `_post_jwt` uses its private helpers; a public safe-POST helper is planned (H4).
- New dependency: `clist-kvstore-auth` (pinned SHA in requirements.txt).
- Tests: `tests/test_host_agreements.py`, same throwaway-container command as
  test_issuer.py plus the shared checkout and docs mounts in its header.

## KV values
All values are AES-GCM encrypted client-side with encKey before being sent.
Server stores and returns opaque ciphertext blobs.

## Database
Per-user SQLite files in /data/{username}.db (Docker volume kvstore_data).
Tables: users (id, username, auth_hash, api_token_hash, token_expires, did_document),
key_values (id, key, value), revoked_tokens (token_hash, expires).

## Language & Runtime
Python 3.11 / Flask / Gunicorn (1 worker, 4 threads since 2026-12-31). Keep one
worker: rate limits and the host re-check lock are in memory. Threads keep one
slow outbound fetch from stalling everything. The old `/api/discussions` route in
routes.py rewrites `discussions.json` without a lock — unused (CList uses
discussions.mooc.ca), so not fixed.

`.dockerignore` (2026-12-31) keeps `.env`, `migration_*.json`, `*.db` and `.git`
out of the image; `.env` reaches the container only via compose `env_file`.

## Environment variables (.env)
- SECRET_KEY  — Flask secret key. Optional since 2026-12-22: if unset, `Config.validate()`
                creates a random one once in `$DATA_DIR/secret_key` (mode 600) and reuses it
                (for self-hosted installs with no .env). The live .env value still wins.
- CORS_ORIGIN — comma-separated allowed CORS origins (default: https://clist.mooc.ca)
- DATA_DIR    — path to SQLite DB and key directory (default: /data)
- ISSUER_URL  — public URL of this kvstore instance, embedded as JWT `iss` claim
                (default: https://kvstore.mooc.ca)
- ALLOWED_KVSTORE_URLS — comma-separated kvstore instances a `/users/<u>/did.html`
                profile page's Follow link is allowed to forward the visitor's
                token to via the `mykvstore` query param (default:
                https://kvstore.mooc.ca,https://kvstore.downes.ca). `mykvstore`
                is attacker-controllable input — `get_did_profile()` in routes.py
                zeroes it out if it's not in this list, since an unchecked value
                would let a crafted profile link exfiltrate a visitor's JWT to
                an arbitrary domain. See SECURITY.md's "Client-side token
                handling rules" section.
- ADMIN_USERNAMES — comma-separated usernames allowed to read/write `/admin/settings`
                (checked via `clist_server_admin.sqlite.is_admin`, same as pastebin/survey).
- CLIST_STATIC_DIR — filesystem path (inside the container) to the paired CList static
                install's directory, where `defaults.js` lives. Default: unset/empty,
                meaning this instance has no paired CList install and `_write_defaults_js()`
                in app.py is a no-op (e.g. kvstore2 — see "Two instances share this code").
                kvstore's value is `/clist_static`, backed by the bind mount in Volumes above.
- DEFAULT_LOCALRSS, DEFAULT_PASTEBIN, DEFAULT_SURVEY, DEFAULT_ANNOTATIONS, DEFAULT_COLLAB,
                DEFAULT_DISCUSSIONS, DEFAULT_PROXYP — `.env`-sourced fallback values for the
                matching `DEFAULT_*` settings, used as the effective value before any admin
                override is saved (defaults match CList's own stock `defaults.js` values, e.g.
                https://localrss.downes.ca, https://pastebin.mooc.ca, etc.). DEFAULT_PROXYP is
                base URL only — proxyp's own ENABLED/ACCESS_KEY settings (unauthenticated-access
                gate) live entirely on proxyp's own side, see /srv/apps/proxyp/CLAUDE.md.
- DEFAULT_PWS (default https://pws.mooc.ca), DEFAULT_SERVER_STATUS (default
                https://status.mooc.ca) — same idea, written to defaults.js as `PWS` and
                `SERVER_STATUS` (added 2026-12-22; previously hand-edited into defaults.js,
                which a restart would have wiped).
- DEFAULT_LATEX_COMPILE (default https://texcompile.mooc.ca — base URL, CList appends
                `/compile`), DEFAULT_DISCORD_BRIDGE (default https://discord.mooc.ca) — same
                idea, written to defaults.js as `LATEX_COMPILE` and `DISCORD_BRIDGE` (added
                2026-12-29 for the self-hosting installer's all-services phase).
- DISCUSSIONS_PARTICIPANT_LEASES (default `true`) — fallback for the matching boolean
                admin setting, written to defaults.js as a real JS boolean (added 2026-12-30;
                previously hand-edited into defaults.js by the PWS work, which the next
                Admin save or container start would have wiped).
- SUGGESTED_HOSTS (default `https://kvstore.mooc.ca,https://kvstore.downes.ca,https://kvstore.fallacies.ca`)
                — fallback for the matching admin setting (added 2026-12-31, stage 4 H5): the
                hosts CList's Admin "Host agreements" panel suggests asking. Written to
                defaults.js as a JSON array; CList hides this host itself.

## Admin settings
Adopted the shared `clist-server-admin` pattern (pinned by commit SHA in
requirements.txt — see /srv/shared/clist-server-admin), same as pastebin/survey.
Settings live in their own small sqlite file, `/data/_settings.db` — kvstore's only
app-wide table; every other table here is per-user (see Database section above).

- `GET/PUT /admin/settings` — admin-only (Bearer token, username in `ADMIN_USERNAMES`).
  Fields: `ENABLED` (boolean — **display-only, not wired to a kill-switch**: unlike
  pastebin/survey, disabling kvstore would break login for every CList user, so this
  flag is kept only for App Settings panel consistency), plus one `url` field per remote
  service CList depends on: `DEFAULT_LOCALRSS`, `DEFAULT_PASTEBIN`, `DEFAULT_SURVEY`,
  `DEFAULT_ANNOTATIONS`, `DEFAULT_COLLAB`, `DEFAULT_DISCUSSIONS`, `DEFAULT_PROXYP`,
  `DEFAULT_PWS`, `DEFAULT_SERVER_STATUS`, `DEFAULT_LATEX_COMPILE`,
  `DEFAULT_DISCORD_BRIDGE`. A blank *effective* value means this server offers no such
  service, and CList then hides it — but only an empty `.env` value produces that (an
  installer leaving a service out). Saving blank in Admin does **not**: the shared
  package's `get_setting()` treats an empty stored value as unset and falls back to the
  `.env` default. Deliberate (2026-12-29, Stephen chose the simpler path over making blank
  an Admin switch); to stop a running service, use that service's own Enabled setting. Plus `ORCID_CLIENT_IDS` (text, a JSON object
  of hostname → ORCID public client ID, validated on save; written to defaults.js as an
  object, falling back to the built-in default map if the stored value is invalid).
  Plus `DISCUSSIONS_PARTICIPANT_LEASES` (boolean switch, default on): on, CList Chat uses
  the Discussions participant-lease routes (`/api/discussions/p2p` + lease refresh); off,
  the older heartbeat and `/api/discussions`. Written to defaults.js as `true`/`false`
  (only the stored string `"false"` means off, as with every boolean admin setting).
  Plus `SUGGESTED_HOSTS` (text, comma-separated canonical https origins, at most 20,
  validated on save; written to defaults.js as an array, or `[]` if the stored value is
  invalid). Suggestions only — nothing is sent to a host until an admin asks.
  CList's Server Status admin entry has no hardcoded URL — it relies on `SERVER_STATUS`.
  `defaults.js` also gets `KVSTORE` = this instance's `ISSUER_URL` (not an admin setting —
  it's the instance's own identity; added 2026-12-22 for self-hosted installs), and
  `ADMIN_USERNAMES` (sorted list from the env var; CList shows its Admin menu entry only to
  these users, falling back to its built-in `config.adminUsername` if absent — display only,
  servers still enforce their own list; added 2026-12-22).
- No `GET /public/settings` route — removed. Instead, every successful `PUT
  /admin/settings` triggers `_write_defaults_js()` (an `after_request` hook in app.py,
  since `register_admin_settings_routes` has no save-hook parameter), which regenerates
  `defaults.js` directly on disk in the paired CList install (via `CLIST_STATIC_DIR`,
  see Environment variables above and Volumes above). `_write_defaults_js()` also runs
  once on every container start, so the file stays in sync with the DB across restarts.
  CList reads `window.CList.defaults.*` from that file directly — no API call, no CORS
  concern, works even for `file://` local installs.
- **Never hand-edit `defaults.js`.** `_write_defaults_js()` rewrites the whole file on every
  container start and every Admin save, so a hand-added line is silently lost. The generated
  file opens with a comment saying so (added 2026-12-30). To add a value, add it to
  `SETTINGS_SCHEMA`/`SETTINGS_DEFAULTS` and write it in `_write_defaults_js()`.
- Consumed by CList's `js/kvstore.js` (`ADMIN_SETTINGS_APPS`), which the "KVStore" entry
  (and five others, one per service) edits via the App Settings panel.
- See /srv/www/clist.mooc.ca/defaults.js and its CLAUDE.md for the CList side of this.

## Rate limiting
- /auth/login: 10/min (flask-limiter, in-memory)
- /auth/register: 5/hour (flask-limiter, in-memory)
- Per-address limits key on the real client since 2026-12-31: `create_app()` wraps
  the app in `ProxyFix(x_for=1)`. That is right only because Caddy (no
  `trusted_proxies`) overwrites any client-sent X-Forwarded-For. Before this,
  every limit keyed on Caddy's container address, i.e. one shared bucket. A
  container on the `web` network calling kvstore:5000 directly can set its own
  X-Forwarded-For.

## History
- v0.1: Original Flask app with HTML UI, JWT tokens, server-stored passphrase (insecure)
- v0.2: Rewritten as pure JSON API with PBKDF2 zero-knowledge auth and opaque long-lived tokens
- v0.3: JWT federation — login issues ES256 JWTs; remote apps verify via JWKS endpoint

## Still To Do
- Delete account endpoint + UI
- Multiple kvstore selection (user-configurable flaskSiteUrl in CList)
- Credential migration between kvstore instances
- App-scoped KV access (JWT `aud` claim or key namespacing — see /srv/TODO.md)
