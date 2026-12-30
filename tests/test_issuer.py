# tests/test_issuer.py — KVStore as token issuer (CList service-authentication
# spec §5.2, §6, §6.5, §10.4). Each refusal in the spec's §12 list that applies
# to the issuer is tested, not just the successful paths.
#
# Run with a throwaway data directory, never the live volume, e.g.:
#   docker run --rm -v /srv/apps/kvstore:/app:ro -w /app \
#     -e DATA_DIR=/tmp/kvtest -e SECRET_KEY=test <kvstore image> \
#     python -m unittest discover -s tests -v
import os
import tempfile
import time
import unittest

os.environ.setdefault('DATA_DIR', tempfile.mkdtemp(prefix='kvtest-'))
os.environ.setdefault('SECRET_KEY', 'test')
os.environ['ISSUER_URL'] = 'https://kvstore.example.org'
os.environ.pop('CLIST_STATIC_DIR', None)

import jwt  # noqa: E402
from werkzeug.datastructures import MultiDict  # noqa: E402

from app import app  # noqa: E402
from extensions import limiter  # noqa: E402
import jwt_utils  # noqa: E402

ISSUER = 'https://kvstore.example.org'
SERVICE = 'https://survey.example.org'
GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange'
ACCESS = 'urn:ietf:params:oauth:token-type:access_token'


class IssuerTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        limiter.enabled = False  # rate limits are not under test here
        cls.client = app.test_client()
        cls.username = f'u{int(time.time() * 1000) % 10**9}'
        cls.auth_hash = 'a' * 64
        r = cls.client.post('/auth/register', json={'username': cls.username,
                                                    'auth_hash': cls.auth_hash})
        assert r.status_code == 201, r.get_json()

    def login(self):
        r = self.client.post('/auth/login', json={'username': self.username,
                                                  'auth_hash': self.auth_hash})
        self.assertEqual(r.status_code, 200)
        return r

    def session_token(self):
        return self.login().get_json()['token']

    def exchange(self, **overrides):
        form = {'grant_type': GRANT, 'client_id': 'clist',
                'subject_token': overrides.pop('subject_token', None) or self.session_token(),
                'subject_token_type': ACCESS, 'resource': SERVICE,
                'requested_token_type': ACCESS}
        form.update(overrides)
        form = {k: v for k, v in form.items() if v is not None}
        return self.client.post('/auth/token', data=form)

    def service_token(self):
        r = self.exchange()
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()['access_token']

    # --- metadata (§5.2) ---

    def test_metadata(self):
        r = self.client.get('/.well-known/oauth-authorization-server')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {
            'issuer': ISSUER,
            'token_endpoint': f'{ISSUER}/auth/token',
            'jwks_uri': f'{ISSUER}/.well-known/jwks.json',
            'revocation_endpoint': f'{ISSUER}/auth/revoke',
            'grant_types_supported': [GRANT],
            'token_endpoint_auth_methods_supported': ['none'],
            'revocation_endpoint_auth_methods_supported': ['none'],
        })

    # --- token exchange success (§6.2, §6.3) ---

    def test_exchange_issues_service_token(self):
        r = self.exchange()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers.get('Cache-Control'), 'no-store')
        body = r.get_json()
        self.assertEqual(body['issued_token_type'], ACCESS)
        self.assertEqual(body['token_type'], 'Bearer')
        self.assertEqual(body['expires_in'], 600)

        token = body['access_token']
        header = jwt.get_unverified_header(token)
        self.assertEqual(header['typ'], 'at+jwt')
        self.assertEqual(header['alg'], 'ES256')
        self.assertEqual(header['kid'], jwt_utils.get_jwks()['keys'][0]['kid'])

        claims = jwt.decode(token, jwt_utils._public_key, algorithms=['ES256'],
                            audience=SERVICE, issuer=ISSUER)
        self.assertEqual(claims['sub'], self.username)
        self.assertEqual(claims['aud'], SERVICE)  # a single string
        self.assertEqual(claims['client_id'], 'clist')
        self.assertIsInstance(claims['iat'], int)
        self.assertEqual(claims['exp'] - claims['iat'], 600)
        self.assertIsInstance(claims['jti'], str)
        self.assertNotEqual(claims['jti'], jwt.decode(
            self.service_token(), options={'verify_signature': False})['jti'])

    def test_login_is_not_cacheable(self):
        self.assertEqual(self.login().headers.get('Cache-Control'), 'no-store')

    def test_session_token_has_no_service_token_markers(self):
        token = self.session_token()
        self.assertNotEqual(jwt.get_unverified_header(token).get('typ'), 'at+jwt')
        self.assertNotIn('aud', jwt.decode(token, options={'verify_signature': False}))

    # --- token exchange refusals (§6.1) ---

    def assertOAuthError(self, response, code):
        self.assertEqual(response.status_code, 400, response.get_json())
        self.assertEqual(response.get_json()['error'], code)
        self.assertEqual(response.headers.get('Cache-Control'), 'no-store')

    def test_refuses_other_grant(self):
        self.assertOAuthError(self.exchange(grant_type='password'), 'unsupported_grant_type')

    def test_refuses_missing_or_wrong_token_types(self):
        self.assertOAuthError(self.exchange(subject_token_type=None), 'invalid_request')
        self.assertOAuthError(self.exchange(
            subject_token_type='urn:ietf:params:oauth:token-type:id_token'), 'invalid_request')
        self.assertOAuthError(self.exchange(
            requested_token_type='urn:ietf:params:oauth:token-type:refresh_token'),
            'invalid_request')

    def test_refuses_missing_client_id(self):
        self.assertOAuthError(self.exchange(client_id=None), 'invalid_request')
        self.assertOAuthError(self.exchange(client_id='bad client'), 'invalid_request')

    def test_refuses_unsupported_parameters(self):
        for name in ('audience', 'actor_token', 'scope'):
            self.assertOAuthError(self.exchange(**{name: 'x'}), 'invalid_request')

    def test_refuses_repeated_parameter(self):
        r = self.client.post('/auth/token', data=MultiDict([
            ('grant_type', GRANT), ('client_id', 'clist'), ('client_id', 'other'),
            ('subject_token', self.session_token()), ('subject_token_type', ACCESS),
            ('resource', SERVICE)]))
        self.assertOAuthError(r, 'invalid_request')

    def test_refuses_zero_or_two_resources(self):
        self.assertOAuthError(self.exchange(resource=None), 'invalid_target')
        r = self.client.post('/auth/token', data=MultiDict([
            ('grant_type', GRANT), ('client_id', 'clist'),
            ('subject_token', self.session_token()), ('subject_token_type', ACCESS),
            ('resource', SERVICE), ('resource', 'https://pastebin.example.org')]))
        self.assertOAuthError(r, 'invalid_target')

    def test_refuses_non_canonical_resource(self):
        for bad in ('http://survey.example.org', 'https://survey.example.org/',
                    'https://Survey.example.org', 'https://survey.example.org/api',
                    'https://survey.example.org:443', 'https://survey.example.org?x=1',
                    'https://user@survey.example.org', 'survey.example.org',
                    'http://127.0.0.1:8787'):
            with self.subTest(resource=bad):
                self.assertOAuthError(self.exchange(resource=bad), 'invalid_target')

    def test_accepts_non_default_port(self):
        self.assertEqual(self.exchange(resource='https://survey.example.org:8443').status_code, 200)

    def test_refuses_issuer_as_resource(self):
        self.assertOAuthError(self.exchange(resource=ISSUER), 'invalid_target')

    def test_refuses_service_token_as_subject(self):
        self.assertOAuthError(self.exchange(subject_token=self.service_token()),
                              'invalid_request')

    def test_refuses_invalid_or_expired_subject(self):
        self.assertOAuthError(self.exchange(subject_token='not-a-token'), 'invalid_request')
        now = int(time.time())
        expired = jwt.encode({'sub': self.username, 'iss': ISSUER,
                              'iat': now - 7200, 'exp': now - 3600},
                             jwt_utils._private_key, algorithm='ES256',
                             headers={'kid': jwt_utils._kid})
        self.assertOAuthError(self.exchange(subject_token=expired), 'invalid_request')

    def test_refuses_subject_signed_by_another_key(self):
        from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
        forged = jwt.encode({'sub': self.username, 'iss': ISSUER,
                             'iat': int(time.time()), 'exp': int(time.time()) + 3600},
                            generate_private_key(SECP256R1()), algorithm='ES256',
                            headers={'kid': jwt_utils._kid})
        self.assertOAuthError(self.exchange(subject_token=forged), 'invalid_request')

    # --- issuer routes refuse service tokens (§6.5) ---

    def test_issuer_routes_refuse_service_tokens(self):
        headers = {'Authorization': f'Bearer {self.service_token()}'}
        self.assertEqual(self.client.get('/auth/verify', headers=headers).status_code, 401)
        self.assertEqual(self.client.get('/get_kvs/', headers=headers).status_code, 401)
        self.assertEqual(self.client.get('/admin/settings', headers=headers).status_code, 401)

    def test_issuer_routes_refuse_session_shaped_token_with_aud(self):
        now = int(time.time())
        token = jwt.encode({'sub': self.username, 'iss': ISSUER, 'aud': SERVICE,
                            'iat': now, 'exp': now + 600},
                           jwt_utils._private_key, algorithm='ES256',
                           headers={'kid': jwt_utils._kid})
        headers = {'Authorization': f'Bearer {token}'}
        self.assertEqual(self.client.get('/get_kvs/', headers=headers).status_code, 401)

    def test_existing_services_refuse_service_tokens(self):
        # Services verifying session JWTs today call jwt.decode without an
        # audience (clist-kvstore-auth); PyJWT then refuses any token with aud.
        with self.assertRaises(jwt.InvalidAudienceError):
            jwt.decode(self.service_token(), jwt_utils._public_key,
                       algorithms=['ES256'], issuer=ISSUER)

    # --- revocation (§10.4) ---

    def test_revoke_session_token(self):
        token = self.session_token()
        headers = {'Authorization': f'Bearer {token}'}
        self.assertEqual(self.client.get('/get_kvs/', headers=headers).status_code, 200)

        r = self.client.post('/auth/revoke', data={'token': token,
                                                   'token_type_hint': 'access_token'})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers.get('Cache-Control'), 'no-store')

        self.assertEqual(self.client.get('/get_kvs/', headers=headers).status_code, 401)
        self.assertEqual(self.client.get('/auth/verify', headers=headers).status_code, 401)
        self.assertOAuthError(self.exchange(subject_token=token), 'invalid_request')
        # revoking twice is harmless
        self.assertEqual(self.client.post('/auth/revoke', data={'token': token}).status_code, 200)

    def test_revoke_leaves_other_sessions_alone(self):
        keep, drop = self.session_token(), None
        time.sleep(1)  # iat differs, so the two JWTs differ
        drop = self.session_token()
        self.assertNotEqual(keep, drop)
        self.client.post('/auth/revoke', data={'token': drop})
        headers = {'Authorization': f'Bearer {keep}'}
        self.assertEqual(self.client.get('/get_kvs/', headers=headers).status_code, 200)

    def test_revoke_refuses_service_token(self):
        r = self.client.post('/auth/revoke', data={'token': self.service_token()})
        self.assertOAuthError(r, 'unsupported_token_type')

    def test_revoke_invalid_token_is_200(self):
        for token in ('garbage.garbage.garbage', 'nobody:abc', 'no-colon'):
            with self.subTest(token=token):
                self.assertEqual(self.client.post('/auth/revoke',
                                                  data={'token': token}).status_code, 200)

    def test_revoke_unknown_user_creates_no_database(self):
        self.client.post('/auth/revoke', data={'token': 'ghostuser123:abc'})
        self.assertFalse(os.path.exists(os.path.join(os.environ['DATA_DIR'],
                                                     'ghostuser123.db')))

    def test_revoke_requires_token(self):
        self.assertOAuthError(self.client.post('/auth/revoke', data={}), 'invalid_request')


class CanonicalOriginTest(unittest.TestCase):

    def test_values(self):
        from utils import canonical_origin
        for good in ('https://a.example', 'https://a.example:8443'):
            self.assertEqual(canonical_origin(good), good)
        for bad in ('https://A.example', 'https://a.example/', 'https://a.example:443',
                    'http://a.example', 'https://a.example#f', 'https://:pw@a.example',
                    'https://a.example:notaport', '', None, 'https://'):
            self.assertIsNone(canonical_origin(bad), bad)


if __name__ == '__main__':
    unittest.main()
