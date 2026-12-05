"""Reject changes to previously validated code, devices and handshake evidence."""
import copy
import unittest
from dataclasses import asdict
from unittest.mock import patch

import managed_relay as manager


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.settings = manager.transport.Settings('br-lan', '192.0.2.250/24',
                                                  '192.0.2.10', '192.0.2.20', '65')
        self.receipt = {'fingerprint': manager.nfq.fingerprint(asdict(self.settings)),
                        'human_picture_controls': True, 'eligible_startups': 1,
                        'errors': 0, 'confirmed_target_bps': 63106000,
                        'transport_sha256': {name: 'unchanged' for name in manager.CORE},
                        'enrollment_sha256': 'unchanged'}

    def test_matching_validation(self):
        with patch.object(manager, 'digest', return_value='unchanged'):
            self.assertEqual(manager.validate(self.receipt, self.settings), self.receipt)

    def test_no_false_success_from_mutation_only(self):
        for key, value in [('human_picture_controls', False), ('eligible_startups', 0),
                           ('errors', 1), ('confirmed_target_bps', 24271000)]:
            with self.subTest(key=key), patch.object(manager, 'digest', return_value='unchanged'):
                altered = copy.deepcopy(self.receipt)
                altered[key] = value
                with self.assertRaises(RuntimeError):
                    manager.validate(altered, self.settings)

    def test_transport_or_enrollment_change_invalidates(self):
        for changed in ('portal_auto.py', 'auto-config.json'):
            with self.subTest(file=changed), patch.object(manager, 'digest',
                    side_effect=lambda p: 'changed' if p.name == changed else 'unchanged'):
                with self.assertRaises(RuntimeError):
                    manager.validate(self.receipt, self.settings)

    def test_other_peer_and_unvalidated_profile_refused(self):
        for settings in (manager.transport.Settings('br-lan', '192.0.2.250/24',
                                                    '192.0.2.11', '192.0.2.20', '65'),
                         manager.transport.Settings('br-lan', '192.0.2.250/24',
                                                    '192.0.2.10', '192.0.2.20', '100')):
            with self.assertRaises(RuntimeError):
                manager.validate(self.receipt, settings)

    def test_reused_pid_not_live(self):
        with patch.object(manager.nfq, 'process_identity', return_value='new'):
            self.assertFalse(manager.live(123, 'old'))


if __name__ == '__main__':
    unittest.main()
