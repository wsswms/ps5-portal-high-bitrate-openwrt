"""The UI can only operate the managed service and cannot retarget a live relay."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import portal_nfq_luci as api
import nfq_profiles


def state(**updates):
    value = {'busy': False, 'namespace_present': False, 'lock_present': False,
             'recovery_required': False, 'validated_transport_65': True,
             'original_enabled': False}
    value.update(updates)
    return value


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.patches = [patch.object(api, 'RUNTIME', Path(self.folder.name)),
                        patch.object(nfq_profiles, 'PROFILE_FILE', Path(self.folder.name) / 'profile.json')]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def test_refuse_unknown_arguments_and_unconfirmed_changes(self):
        for method, args in [('profile', {'profile': '100', 'experimental': 0}),
                             ('profile', {'profile': '65', 'experimental': 1, 'path': '/tmp'}),
                             ('autostart', {'enabled': True}), ('start', {'disconnected': 0}),
                             ('stop', {'disconnected': 0})]:
            with self.subTest(method=method), self.assertRaises(ValueError):
                api.valid(method, args)

    def test_profile_requires_idle_and_preserves_65(self):
        for flag in ('busy', 'namespace_present', 'lock_present', 'recovery_required'):
            with self.subTest(flag=flag), patch.object(api, 'status', return_value=state(**{flag: True})):
                with self.assertRaises(RuntimeError):
                    api.dispatch('profile', {'profile': '100', 'experimental': 1})
                self.assertFalse(nfq_profiles.PROFILE_FILE.exists())
        with patch.object(api, 'status', return_value=state()):
            api.dispatch('profile', {'profile': '100', 'experimental': 1})
        self.assertEqual(nfq_profiles.load()['profile'], '100')

    def test_start_blocks_original_or_missing_baseline(self):
        for update in ({'original_enabled': True}, {'validated_transport_65': False}, {'busy': True}):
            with self.subTest(update=update), patch.object(api, 'status', return_value=state(**update)), \
                    patch.object(api, 'command') as command:
                with self.assertRaises(RuntimeError):
                    api.dispatch('start', {'disconnected': 1})
                command.assert_not_called()

    def test_boot_toggle_does_not_start_or_stop_service(self):
        with patch.object(api, 'status', return_value=state(busy=True)), patch.object(api, 'command') as command:
            api.dispatch('autostart', {'enabled': 1})
            command.assert_called_once_with(api.SERVICE, 'enable')

    def test_stop_uses_only_dedicated_service(self):
        with patch.object(api, 'status', return_value=state(busy=True)), patch.object(api, 'command') as command:
            api.dispatch('stop', {'disconnected': 1})
            command.assert_called_once_with(api.SERVICE, 'stop')


if __name__ == '__main__':
    unittest.main()
