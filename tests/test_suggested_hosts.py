# tests/test_suggested_hosts.py — the SUGGESTED_HOSTS admin setting (draft
# /srv/www/clist.mooc.ca/docs/host-agreements.md §5.3.6), which kvstore writes
# into the paired CList install's defaults.js for the Admin "Host agreements"
# panel.
#
# Run with a throwaway data directory, never the live volume (same command as
# tests/test_host_agreements.py; this file alone needs no extra mounts).
import os
import re
import json
import sqlite3
import tempfile
import unittest
from unittest import mock

os.environ.setdefault('DATA_DIR', tempfile.mkdtemp(prefix='kvtest-'))
os.environ.setdefault('SECRET_KEY', 'test')
os.environ['ISSUER_URL'] = 'https://kvstore.example.org'
os.environ.pop('CLIST_STATIC_DIR', None)
os.environ.pop('SUGGESTED_HOSTS', None)

import app as kvapp  # noqa: E402
from config import Config  # noqa: E402


class ValidateTest(unittest.TestCase):

    def test_default_is_the_three_hosts(self):
        hosts, err = kvapp._parse_suggested_hosts(kvapp.SETTINGS_DEFAULTS['SUGGESTED_HOSTS'])
        self.assertIsNone(err)
        self.assertEqual(hosts, ['https://kvstore.mooc.ca', 'https://kvstore.downes.ca',
                                 'https://kvstore.fallacies.ca'])

    def test_blank_means_no_suggestions(self):
        self.assertEqual(kvapp._parse_suggested_hosts(' , '), ([], None))

    def test_spaces_around_entries_are_ignored(self):
        hosts, err = kvapp._parse_suggested_hosts(' https://a.example.org ,https://b.example.org')
        self.assertIsNone(err)
        self.assertEqual(hosts, ['https://a.example.org', 'https://b.example.org'])

    def test_non_canonical_entries_are_refused(self):
        for bad in ('kvstore.example.org', 'http://kvstore.example.org',
                    'https://kvstore.example.org/', 'https://kvstore.example.org/path',
                    'https://KVSTORE.example.org'):
            with self.subTest(bad=bad):
                self.assertIsNotNone(kvapp._validate_suggested_hosts(bad))

    def test_too_many_hosts_are_refused(self):
        many = ','.join(f'https://h{i}.example.org' for i in range(kvapp._SUGGESTED_HOSTS_MAX + 1))
        self.assertIsNotNone(kvapp._validate_suggested_hosts(many))

    def test_setting_is_in_the_schema_with_its_check(self):
        field = next(f for f in kvapp.SETTINGS_SCHEMA if f.key == 'SUGGESTED_HOSTS')
        self.assertIs(field.validate, kvapp._validate_suggested_hosts)
        self.assertFalse(field.sensitive)


class DefaultsJsTest(unittest.TestCase):
    """_write_defaults_js() writes SUGGESTED_HOSTS as a JSON array."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='clist-static-')
        patcher = mock.patch.object(Config, 'CLIST_STATIC_DIR', self.dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.store, '')

    def store(self, value):
        db = sqlite3.connect(kvapp.SETTINGS_DB_PATH)
        db.execute("INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)",
                   ('SUGGESTED_HOSTS', value))
        db.commit()
        db.close()

    def written(self):
        kvapp._write_defaults_js()
        with open(os.path.join(self.dir, 'defaults.js')) as f:
            text = f.read()
        match = re.search(r'^    SUGGESTED_HOSTS: (.*),$', text, re.M)
        self.assertIsNotNone(match, text)
        return json.loads(match.group(1))

    def test_default_hosts_are_written(self):
        self.assertEqual(self.written(), ['https://kvstore.mooc.ca', 'https://kvstore.downes.ca',
                                          'https://kvstore.fallacies.ca'])

    def test_saved_value_wins(self):
        self.store('https://kvstore.example.net')
        self.assertEqual(self.written(), ['https://kvstore.example.net'])

    def test_bad_stored_value_writes_no_suggestions(self):
        # A value that skipped validation must not break defaults.js
        self.store('https://ok.example.org,not-a-host')
        self.assertEqual(self.written(), [])


if __name__ == '__main__':
    unittest.main()
