"""Offline regression tests; never contacts a phone or claims a reward."""
import argparse
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import zeekr_adb as z


class HelperTests(unittest.TestCase):
    def snapshot(self):
        return {'serial': 'target', 'device': z.EXPECTED_DEVICE, 'captured_at': 1000,
                'width': 1200, 'height': 2670,
                'foreground': 'mResumedActivity: ActivityRecord ' + z.PACKAGE + '/Main'}

    def test_fresh_valid_action(self):
        z.validate_action(self.snapshot(), 'target', 'tap', [100, 200], current=1010)
        z.validate_action(self.snapshot(), 'target', 'swipe', [600, 2000, 600, 900, 450], current=1010)

    def test_stale_used_other_device_and_wrong_app_rejected(self):
        for edit in ({'captured_at': 500}, {'used_at': 'earlier'}, {'device': 'other'},
                     {'serial': 'other'}, {'foreground': 'com.android.settings/Main'}):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                z.validate_action({**self.snapshot(), **edit}, 'target', 'tap', [100, 200], current=1010)

    def test_bad_coordinates_and_arguments_rejected(self):
        for action, values in [('tap', [-1, 5]), ('tap', [1200, 5]), ('tap', [5]),
                               ('swipe', [1, 2, 3, 4, 0]), ('back', [5])]:
            with self.subTest(action=action, values=values), self.assertRaises(ValueError):
                z.validate_action(self.snapshot(), 'target', action, values, current=1010)

    def test_discovery_ignores_unrelated_phone(self):
        calls = []
        def fake(*args, **kwargs):
            calls.append(args)
            if args == ('devices', '-l'):
                return 'List of devices attached\nadb-other._adb-tls-connect._tcp device\n'
            if args == ('mdns', 'services'):
                return 'adb-other _adb._tcp 10.0.0.9:5555\nadb-55c60149-new _adb-tls-connect._tcp 10.0.0.2:45678'
            if args == ('connect', '10.0.0.2:45678'):
                return 'connected'
            if args[-2:] == ('getprop', 'ro.serialno'):
                return z.EXPECTED_DEVICE
            return ''
        with patch.object(z, 'run_adb', side_effect=fake):
            result = z.connect(argparse.Namespace(serial=None))
        self.assertEqual(result['serial'], '10.0.0.2:45678')
        self.assertFalse(any('10.0.0.9:5555' in c for c in calls))

    def test_wrong_identity_never_gets_input(self):
        calls = []
        def fake(*args, **kwargs):
            calls.append(args)
            if args == ('mdns', 'services'):
                return 'adb-55c60149-fake _adb-tls-connect._tcp 10.0.0.3:1234'
            if args[-2:] == ('getprop', 'ro.serialno'):
                return 'wrong-device'
            return ''
        with patch.object(z, 'run_adb', side_effect=fake), self.assertRaises(RuntimeError):
            z.connect(argparse.Namespace(serial=None))
        self.assertFalse(any('input' in c for c in calls))

    def test_input_timeout_consumes_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'snap.json'
            z.json_write(path, {**self.snapshot(), 'captured_at': z.time.time()})
            args = argparse.Namespace(serial='target', snapshot=path, action='tap', values=[10, 20])
            with patch.object(z, 'verified'), patch.object(z, 'check_app'), \
                    patch.object(z, 'run_adb', side_effect=RuntimeError('timeout')):
                with self.assertRaises(RuntimeError):
                    z.act(args)
            self.assertIn('used_at', json.loads(path.read_text()))

    def test_record_roundtrip_and_invalid_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'event.json'
            z.json_write(path, {'key': 'test:task', 'status': 'pending', 'note': 'await receipt'})
            args = argparse.Namespace(state_dir=root, file=path, days=7)
            result = z.record(args)
            events = z.history(args)['events']
            self.assertEqual(events[0]['status'], 'pending')
            self.assertEqual(Path(result['path']).stat().st_mode & 0o777, 0o600)
            z.json_write(path, {'key': 'test', 'status': 'invented', 'note': 'no'})
            with self.assertRaises(ValueError):
                z.record(args)
            self.assertEqual(len(z.history(args)['events']), 1)


if __name__ == '__main__':
    unittest.main()
