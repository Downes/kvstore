# tests/test_host_agreements.py — host agreements (DRAFT
# /srv/www/clist.mooc.ca/docs/host-agreements.md §5.3). The network is faked:
# other hosts' documents, metadata and keys come from a dict, never a fetch.
#
# Run with a throwaway data directory, never the live volume; the image has
# no clist-kvstore-auth until it is rebuilt, so mount the shared checkout:
#   docker run --rm -v /srv/apps/kvstore:/app:ro \
#     -v /srv/shared/clist-kvstore-auth:/cka:ro -e PYTHONPATH=/cka -w /app \
#     -v /srv/www/clist.mooc.ca/docs:/clist/docs:ro \
#     -e DATA_DIR=/tmp/kvtest -e SECRET_KEY=test -e ADMIN_USERNAMES=hostadmin \
#     <kvstore image> python -m unittest discover -s tests -v
# (the draft-schema check skips unless jsonschema is installed in the container)
import base64
import json
import os
import tempfile
import time
import unittest

os.environ.setdefault('DATA_DIR', tempfile.mkdtemp(prefix='kvtest-'))
os.environ.setdefault('SECRET_KEY', 'test')
os.environ['ISSUER_URL'] = 'https://kvstore.example.org'
os.environ['ADMIN_USERNAMES'] = os.environ.get('ADMIN_USERNAMES') or 'hostadmin'
os.environ.pop('CLIST_STATIC_DIR', None)

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key  # noqa: E402
from clist_kvstore_auth import issuer_keys  # noqa: E402
from clist_kvstore_auth.safe_fetch import FetchError  # noqa: E402

from app import app  # noqa: E402
from extensions import limiter  # noqa: E402
import host_agreements as ha  # noqa: E402

OWN = 'https://kvstore.example.org'
OTHER = 'https://kvstore.other.org'
THIRD = 'https://kvstore.third.org'
SPEC = ha.SPEC_KEY


def b64(n):
    return base64.urlsafe_b64encode(n.to_bytes(32, 'big')).rstrip(b'=').decode()


class FakeHost:
    """Another CList host: its key, metadata, JWKS and host document."""

    def __init__(self, issuer, accepts=(), name='Other CList'):
        self.issuer, self.key, self.kid = issuer, generate_private_key(SECP256R1()), 'k1'
        self.accepts, self.name = list(accepts), name
        self.extra_services = []  # services listed that aren't this host's own

    def documents(self):
        nums = self.key.public_key().public_numbers()
        iss = self.issuer
        service = iss.replace('kvstore.', 'pastebin.')
        return {
            # its own service, trusting it plus the hosts it accepts (§5.3.4)
            f'{service}/.well-known/clist-service.json': {
                'url': f'{service}/.well-known/clist-service.json',
                'specs': {ha.SERVICE_AUTH_KEY: [{
                    'version': '1.0', 'credentials': ['service-token'],
                    'issuerTrust': 'allowlist', 'issuers': [iss] + self.accepts}]}},
            f'{iss}/.well-known/oauth-authorization-server':
                {'issuer': iss, 'jwks_uri': f'{iss}/.well-known/jwks.json'},
            f'{iss}/.well-known/jwks.json': {'keys': [{
                'kty': 'EC', 'crv': 'P-256', 'kid': self.kid, 'alg': 'ES256',
                'x': b64(nums.x), 'y': b64(nums.y)}]},
            f'{iss}/.well-known/clist-service.json': {
                'url': f'{iss}/.well-known/clist-service.json',
                'specs': {SPEC: [{'version': '1.0', 'name': self.name,
                                  'requestEndpoint': f'{iss}/hosts/requests',
                                  'services': [{'origin': service, 'type': 'CListBin'},
                                               {'origin': 'http://bad.example', 'type': 'X'}]
                                  + self.extra_services,
                                  'accepts': self.accepts}]}},
        }

    def request(self, **overrides):
        now = int(time.time())
        claims = {'iss': self.issuer, 'aud': OWN, 'iat': now, 'exp': now + 600,
                  'jti': os.urandom(8).hex(), 'name': self.name, 'message': 'hello'}
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, self.key, algorithm='ES256',
                          headers={'kid': self.kid, 'typ': ha.REQUEST_TYP})


class HostAgreementsTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.client = app.test_client()
        cls.admin = 'hostadmin'
        r = cls.client.post('/auth/register', json={'username': cls.admin, 'auth_hash': 'b' * 64})
        assert r.status_code in (201, 409), r.get_json()
        r = cls.client.post('/auth/login', json={'username': cls.admin, 'auth_hash': 'b' * 64})
        cls.admin_headers = {'Authorization': f"Bearer {r.get_json()['token']}"}

    def setUp(self):
        self._limiter_was = limiter.enabled
        limiter.enabled = False
        limiter.reset()
        issuer_keys.clear_cache()
        with ha._db() as db:
            for table in ('accepts', 'pending', 'declined', 'seen_jti', 'outgoing',
                          'accepted_by', 'meta'):
                db.execute(f'DELETE FROM {table}')
            # a fresh re-check, so tests don't start background threads
            db.execute("INSERT INTO meta VALUES ('last_recheck', ?)", (str(int(time.time())),))
        self.hosts = {}
        self.posted = []
        self.other_docs = {}  # documents of services no fake host owns
        self.add_host(FakeHost(OTHER))

        def fake_fetch(url, *a, **k):
            if url in self.other_docs:
                return json.loads(json.dumps(self.other_docs[url]))
            for host in self.hosts.values():
                docs = host.documents()
                if url in docs:
                    return json.loads(json.dumps(docs[url]))
            raise FetchError(f'no such document {url}')

        def fake_post(url, token):
            self.posted.append((url, token))
            return 202, {'status': 'pending'}

        self._saved = (ha.fetch, issuer_keys.fetch, ha.post)
        ha.fetch = issuer_keys.fetch = fake_fetch
        ha.post = fake_post

    def tearDown(self):
        ha.fetch, issuer_keys.fetch, ha.post = self._saved
        limiter.enabled = self._limiter_was

    def add_host(self, host):
        self.hosts[host.issuer] = host
        return host

    def send(self, token, content_type='application/jwt'):
        return self.client.post('/hosts/requests', data=token, content_type=content_type)

    def doc_entry(self):
        r = self.client.get('/.well-known/clist-service.json')
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body['url'], f'{OWN}/.well-known/clist-service.json')
        return body['specs'][SPEC][0]

    # --- the host document (§5.3.1) ---

    def test_document(self):
        entry = self.doc_entry()
        self.assertEqual(entry['version'], '1.0')
        self.assertEqual(entry['requestEndpoint'], f'{OWN}/hosts/requests')
        self.assertEqual(entry['name'], 'kvstore.example.org')  # HOST_NAME unset
        self.assertEqual(entry['accepts'], [])
        self.assertEqual(entry['acceptedBy'], [])
        self.assertIn({'origin': 'https://pastebin.mooc.ca', 'type': 'CListBin'},
                      entry['services'])
        for service in entry['services']:
            self.assertRegex(service['origin'], r'^https://[^/]+$')

    def test_document_matches_draft_schema(self):
        schema_path = '/clist/docs/clist-host-agreements.schema.json'
        try:
            import jsonschema
            with open(schema_path) as f:
                schema = json.load(f)
        except (ImportError, OSError):
            self.skipTest('jsonschema or the CList docs are not available here')
        self.client.post('/admin/hosts/accepts', json={'issuer': OTHER},
                         headers=self.admin_headers)
        jsonschema.validate(self.client.get('/.well-known/clist-service.json').get_json(), schema)

    def test_service_auth_entry_absent(self):
        # CList's stage 3 issuer check reads service-auth entries here; there are none
        r = self.client.get('/.well-known/clist-service.json').get_json()
        self.assertEqual(list(r['specs']), [SPEC])

    # --- receiving a request (§5.3.2) ---

    def test_request_stored_as_pending(self):
        r = self.send(self.hosts[OTHER].request())
        self.assertEqual(r.status_code, 202, r.get_json())
        self.assertEqual(r.get_json(), {'status': 'pending'})
        listing = self.client.get('/admin/hosts', headers=self.admin_headers).get_json()
        self.assertEqual([(p['issuer'], p['name'], p['message']) for p in listing['pending']],
                         [(OTHER, 'Other CList', 'hello')])
        self.assertEqual(self.doc_entry()['accepts'], [])  # nothing accepted by a request

    def test_refuses_wrong_content_type(self):
        r = self.send(self.hosts[OTHER].request(), content_type='application/json')
        self.assertEqual(r.status_code, 400)

    def test_refuses_malformed(self):
        for token in ('not-a-jws', '', 'a.b.c'):
            with self.subTest(token=token):
                self.assertEqual(self.send(token).status_code, 400)

    def test_refuses_too_large(self):
        self.assertEqual(self.send('a' * (ha.MAX_REQUEST_BYTES + 1)).status_code, 400)

    def test_refuses_wrong_typ(self):
        host = self.hosts[OTHER]
        now = int(time.time())
        token = jwt.encode({'iss': OTHER, 'aud': OWN, 'iat': now, 'exp': now + 600, 'jti': 'x'},
                           host.key, algorithm='ES256', headers={'kid': 'k1', 'typ': 'at+jwt'})
        self.assertEqual(self.send(token).status_code, 400)

    def test_refuses_bad_claims(self):
        host, now = self.hosts[OTHER], int(time.time())
        cases = {
            'wrong aud': {'aud': 'https://kvstore.elsewhere.org'},
            'aud list': {'aud': [OWN]},
            'own iss': {'iss': OWN},
            'non-canonical iss': {'iss': 'https://kvstore.other.org/'},
            'expired': {'iat': now - 700, 'exp': now - 100},
            'too long': {'exp': now + 601},
            'future iat': {'iat': now + 300, 'exp': now + 600},
            'no jti': {'jti': None},
            'long message': {'message': 'm' * 501},
            'long name': {'name': 'n' * 101},
            'message not text': {'message': 5},
        }
        for label, overrides in cases.items():
            with self.subTest(label):
                r = self.send(host.request(**overrides))
                self.assertEqual(r.status_code, 400, r.get_json())
                self.assertEqual(r.get_json()['error'], 'invalid_request')

    def test_refuses_replayed_jti(self):
        token = self.hosts[OTHER].request()
        self.assertEqual(self.send(token).status_code, 202)
        self.client.post('/admin/hosts/decline', json={'issuer': OTHER},
                         headers=self.admin_headers)
        self.assertEqual(self.send(token).status_code, 400)

    def test_refuses_bad_signature(self):
        impostor = FakeHost(OTHER)  # same issuer name, different key
        r = self.send(impostor.request())
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.get_json()['error'], 'invalid_signature')

    def test_refuses_unreachable_or_mismatched_issuer(self):
        stranger = FakeHost('https://kvstore.stranger.org')  # not served by the fake network
        self.assertEqual(self.send(stranger.request()).status_code, 401)
        liar = self.add_host(FakeHost('https://kvstore.liar.org'))
        docs = liar.documents()
        docs['https://kvstore.liar.org/.well-known/oauth-authorization-server']['issuer'] = OTHER
        liar.documents = lambda: docs
        self.assertEqual(self.send(liar.request()).status_code, 401)

    def test_already_accepted(self):
        self.client.post('/admin/hosts/accepts', json={'issuer': OTHER},
                         headers=self.admin_headers)
        r = self.send(self.hosts[OTHER].request())
        self.assertEqual((r.status_code, r.get_json()), (200, {'status': 'accepted'}))

    def test_repeat_request_updates_pending_one(self):
        self.assertEqual(self.send(self.hosts[OTHER].request()).status_code, 202)
        with ha._db() as db:
            first = dict(db.execute('SELECT * FROM pending').fetchone())
        # answered exactly like a first request (and like a declined one), so
        # a requester can't tell pending from declined
        r = self.send(self.hosts[OTHER].request(message='hello, fixed'))
        self.assertEqual((r.status_code, r.get_json()), (202, {'status': 'pending'}))
        with ha._db() as db:
            rows = [dict(row) for row in db.execute('SELECT * FROM pending')]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['message'], 'hello, fixed')
        # the expiry is not reset
        self.assertEqual((rows[0]['received_at'], rows[0]['expires_at']),
                         (first['received_at'], first['expires_at']))

    def test_repeat_request_not_blocked_by_cap(self):
        self.assertEqual(self.send(self.hosts[OTHER].request()).status_code, 202)
        with ha._db() as db:
            now = int(time.time())
            for i in range(ha.MAX_PENDING):
                db.execute('INSERT INTO pending VALUES (?, NULL, NULL, ?, ?)',
                           (f'https://h{i}.example', now, now + 1000))
        self.assertEqual(self.send(self.hosts[OTHER].request()).status_code, 202)

    def test_pending_cap(self):
        with ha._db() as db:
            now = int(time.time())
            for i in range(ha.MAX_PENDING):
                db.execute('INSERT INTO pending VALUES (?, NULL, NULL, ?, ?)',
                           (f'https://h{i}.example', now, now + 1000))
        r = self.send(self.hosts[OTHER].request())
        self.assertEqual(r.status_code, 429)
        self.assertIn('Retry-After', r.headers)

    def test_pending_expires(self):
        self.assertEqual(self.send(self.hosts[OTHER].request()).status_code, 202)
        with ha._db() as db:
            db.execute('UPDATE pending SET expires_at = ?', (int(time.time()) - 1,))
        listing = self.client.get('/admin/hosts', headers=self.admin_headers).get_json()
        self.assertEqual(listing['pending'], [])

    def test_rate_limit_per_address(self):
        limiter.enabled = True
        statuses = [self.send('junk', content_type='application/jwt').status_code
                    for _ in range(11)]
        self.assertEqual(statuses[:10], [400] * 10)
        self.assertEqual(statuses[10], 429)
        r = self.send('junk')
        self.assertIn('Retry-After', r.headers)

    def test_rate_limit_keys_on_forwarded_client_address(self):
        # behind Caddy every request comes from one address; ProxyFix must
        # make the limit follow the real client from X-Forwarded-For
        limiter.enabled = True

        def send_from(address):
            return self.client.post('/hosts/requests', data='junk',
                                    content_type='application/jwt',
                                    headers={'X-Forwarded-For': address}).status_code
        self.assertEqual([send_from('203.0.113.1') for _ in range(11)][-1], 429)
        self.assertEqual(send_from('203.0.113.2'), 400)

    def test_declined_is_silent(self):
        self.assertEqual(self.send(self.hosts[OTHER].request()).status_code, 202)
        r = self.client.post('/admin/hosts/decline', json={'issuer': OTHER},
                             headers=self.admin_headers)
        self.assertEqual(r.status_code, 200)
        # a new request looks stored, but nothing is pending
        r = self.send(self.hosts[OTHER].request())
        self.assertEqual((r.status_code, r.get_json()), (202, {'status': 'pending'}))
        listing = self.client.get('/admin/hosts', headers=self.admin_headers).get_json()
        self.assertEqual(listing['pending'], [])

    # --- administrator actions (§5.3.3) ---

    def test_admin_routes_require_admin(self):
        r = self.client.post('/auth/register', json={'username': 'notadmin1', 'auth_hash': 'c' * 64})
        r = self.client.post('/auth/login', json={'username': 'notadmin1', 'auth_hash': 'c' * 64})
        user = {'Authorization': f"Bearer {r.get_json()['token']}"}
        for method, path in (('get', '/admin/hosts'), ('get', f'/admin/hosts/inspect?issuer={OTHER}'),
                             ('post', '/admin/hosts/approve'), ('post', '/admin/hosts/decline'),
                             ('post', '/admin/hosts/accepts'),
                             ('delete', f'/admin/hosts/accepts?issuer={OTHER}'),
                             ('post', '/admin/hosts/send'), ('post', '/admin/hosts/recheck')):
            with self.subTest(path=path):
                call = getattr(self.client, method)
                self.assertEqual(call(path, json={'issuer': OTHER}).status_code, 401)
                self.assertEqual(call(path, json={'issuer': OTHER}, headers=user).status_code, 403)
        self.assertEqual(self.doc_entry()['accepts'], [])

    def test_approve_adds_and_offers_request_back(self):
        self.send(self.hosts[OTHER].request())
        r = self.client.post('/admin/hosts/approve', json={'issuer': OTHER},
                             headers=self.admin_headers)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()['offerRequest'],
                         {'issuer': OTHER, 'alreadyAcceptsUs': False, 'alreadyAsked': False})
        self.assertEqual(self.posted, [])  # offered, never sent by itself
        self.assertEqual(self.doc_entry()['accepts'], [OTHER])

    def test_approve_needs_pending(self):
        r = self.client.post('/admin/hosts/approve', json={'issuer': OTHER},
                             headers=self.admin_headers)
        self.assertEqual(r.status_code, 404)

    def test_add_directly_needs_valid_metadata(self):
        r = self.client.post('/admin/hosts/accepts', json={'issuer': 'https://kvstore.stranger.org'},
                             headers=self.admin_headers)
        self.assertEqual(r.status_code, 422)
        for bad in ('https://kvstore.other.org/', 'http://kvstore.other.org', OWN, None):
            with self.subTest(issuer=bad):
                r = self.client.post('/admin/hosts/accepts', json={'issuer': bad},
                                     headers=self.admin_headers)
                self.assertEqual(r.status_code, 400)
        r = self.client.post('/admin/hosts/accepts', json={'issuer': OTHER},
                             headers=self.admin_headers)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.doc_entry()['accepts'], [OTHER])

    def test_remove(self):
        self.client.post('/admin/hosts/accepts', json={'issuer': OTHER}, headers=self.admin_headers)
        r = self.client.delete(f'/admin/hosts/accepts?issuer={OTHER}', headers=self.admin_headers)
        self.assertEqual(r.get_json(), {'status': 'removed'})
        self.assertEqual(self.doc_entry()['accepts'], [])

    def test_inspect(self):
        self.hosts[OTHER].accepts = [OWN]
        r = self.client.get(f'/admin/hosts/inspect?issuer={OTHER}', headers=self.admin_headers)
        body = r.get_json()
        self.assertTrue(body['metadataValid'])
        self.assertEqual(body['host']['name'], 'Other CList')
        self.assertTrue(body['host']['acceptsUs'])
        # the malformed http service is dropped, never repaired
        self.assertEqual(body['host']['services'],
                         [{'origin': 'https://pastebin.other.org', 'type': 'CListBin'}])

    # --- sending a request (§5.3.2) ---

    def test_send_signs_request_for_target(self):
        r = self.client.post('/admin/hosts/send', json={'issuer': OTHER, 'message': 'hi'},
                             headers=self.admin_headers)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json(), {'issuer': OTHER, 'httpStatus': 202, 'result': 'pending'})
        url, token = self.posted[0]
        self.assertEqual(url, f'{OTHER}/hosts/requests')
        header = jwt.get_unverified_header(token)
        self.assertEqual((header['alg'], header['typ']), ('ES256', ha.REQUEST_TYP))
        import jwt_utils
        claims = jwt.decode(token, jwt_utils._public_key, algorithms=['ES256'],
                            audience=OTHER, issuer=OWN)
        self.assertEqual(claims['message'], 'hi')
        self.assertLessEqual(claims['exp'] - claims['iat'], 600)
        listing = self.client.get('/admin/hosts', headers=self.admin_headers).get_json()
        self.assertEqual([o['issuer'] for o in listing['outgoing']], [OTHER])

    def test_our_request_verifies_at_a_receiving_kvstore(self):
        # what we send passes our own receiver's checks, as another kvstore would see it
        import jwt_utils
        token = ha.build_request(OWN)  # addressed to ourselves only for this check
        claims = jwt.decode(token, jwt_utils._public_key, algorithms=['ES256'], audience=OWN)
        self.assertEqual(claims['iss'], OWN)

    def test_send_refuses_endpoint_on_other_origin(self):
        host = self.hosts[OTHER]
        docs = host.documents()
        docs[f'{OTHER}/.well-known/clist-service.json']['specs'][SPEC][0]['requestEndpoint'] = \
            'https://evil.example/hosts/requests'
        host.documents = lambda: docs
        r = self.client.post('/admin/hosts/send', json={'issuer': OTHER},
                             headers=self.admin_headers)
        self.assertEqual(r.status_code, 502)
        self.assertEqual(self.posted, [])

    # --- acceptedBy re-check (§5.3.1) ---

    def test_recheck_lists_only_hosts_that_accept_us(self):
        self.hosts[OTHER].accepts = [OWN]
        self.add_host(FakeHost(THIRD, accepts=['https://kvstore.someone.org'], name='Third'))
        self.client.post('/admin/hosts/accepts', json={'issuer': OTHER}, headers=self.admin_headers)
        self.client.post('/admin/hosts/send', json={'issuer': THIRD}, headers=self.admin_headers)
        self.assertTrue(ha.recheck_accepted_by())
        self.assertEqual(self.doc_entry()['acceptedBy'], [{
            'issuer': OTHER, 'name': 'Other CList',
            'services': [{'origin': 'https://pastebin.other.org', 'type': 'CListBin'}]}])
        # a host that stops listing us is removed at the next check
        self.hosts[OTHER].accepts = []
        ha.recheck_accepted_by()
        self.assertEqual(self.doc_entry()['acceptedBy'], [])

    def test_recheck_keeps_entry_through_short_outage(self):
        self.hosts[OTHER].accepts = [OWN]
        self.client.post('/admin/hosts/accepts', json={'issuer': OTHER}, headers=self.admin_headers)
        ha.recheck_accepted_by()
        del self.hosts[OTHER]
        ha.recheck_accepted_by()
        self.assertEqual([e['issuer'] for e in self.doc_entry()['acceptedBy']], [OTHER])
        with ha._db() as db:
            db.execute('UPDATE accepted_by SET checked_at = ?',
                       (int(time.time()) - 3 * ha.RECHECK_SECONDS,))
        ha.recheck_accepted_by()
        self.assertEqual(self.doc_entry()['acceptedBy'], [])

    def test_recheck_keeps_only_services_that_confirm(self):
        other = self.hosts[OTHER]
        other.accepts = [OWN]
        other.extra_services = [
            # someone else's service, which doesn't trust OTHER
            {'origin': 'https://popular.example', 'type': 'CListBin'},
            # a service open to any issuer
            {'origin': 'https://open.example', 'type': 'Survey'},
            # trusts OTHER but not our users
            {'origin': 'https://notus.example', 'type': 'Annotate'},
            # no document at all
            {'origin': 'https://missing.example', 'type': 'Collab'},
            # a document whose url is for another origin
            {'origin': 'https://moved.example', 'type': 'PWS'},
        ]

        def service_doc(origin, entry, url=None):
            self.other_docs[f'{origin}/.well-known/clist-service.json'] = {
                'url': url or f'{origin}/.well-known/clist-service.json',
                'specs': {ha.SERVICE_AUTH_KEY: [dict(version='1.0', **entry)]}}
        service_doc('https://popular.example',
                    {'issuerTrust': 'allowlist', 'issuers': ['https://kvstore.popular.example', OWN]})
        service_doc('https://open.example', {'issuerTrust': 'open'})
        service_doc('https://notus.example', {'issuerTrust': 'allowlist', 'issuers': [OTHER]})
        service_doc('https://moved.example', {'issuerTrust': 'open'},
                    url='https://elsewhere.example/.well-known/clist-service.json')
        self.client.post('/admin/hosts/accepts', json={'issuer': OTHER}, headers=self.admin_headers)
        ha.recheck_accepted_by()
        self.assertEqual(self.doc_entry()['acceptedBy'][0]['services'], [
            {'origin': 'https://pastebin.other.org', 'type': 'CListBin'},
            {'origin': 'https://open.example', 'type': 'Survey'}])


if __name__ == '__main__':
    unittest.main()
