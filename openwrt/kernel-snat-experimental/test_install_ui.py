"""Installer refuses a live relay and restores files on a partial install failure."""
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location('install_ui', str(Path(__file__).with_name('install-ui.py')))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = self.root / 'app'; self.app.mkdir()
        self.src = self.root / 'src'; self.src.mkdir()
        self.run = self.root / 'run'; self.run.mkdir()
        self.backup = self.root / 'backup'; self.backup.mkdir()
        self.release = self.root / 'release'; self.release.touch()
        self.service = self.root / 'service'; self.service.touch()
        (self.app / 'managed_relay.py').write_text('old manager')
        (self.app / 'signed.py').write_text('same signed transport')
        (self.src / 'signed.py').write_text('same signed transport')
        (self.src / 'new.py').write_text('x = 1\n')
        (self.src / 'more.py').write_text('y = 2\n')
        self.target = self.app / 'managed_relay.py'
        self.extra = self.root / 'ui' / 'other.py'
        settings = SimpleNamespace(load=MagicMock(return_value={}))
        transport = SimpleNamespace(HANDLE=self.root / 'netns', ENGINE_LOCK=self.root / 'engine.lock',
                                    Settings=settings, read_json=MagicMock(return_value={}))
        self.existing = SimpleNamespace(CORE=('signed.py',), RECEIPT=self.root / 'receipt',
                                        transport=transport, validate=MagicMock())
        fields = {'APP': self.app, 'SRC': self.src, 'RUN': self.run,
                  'OPENWRT_RELEASE': self.release, 'INIT_SERVICE': self.service,
                  'HOST_LINK': self.root / 'host-link', 'BACKUP_DIR': self.backup,
                  'FILES': {'new.py': (self.target, 0o600), 'more.py': (self.extra, 0o600)}}
        for key, val in fields.items():
            p = patch.object(installer, key, val); p.start(); self.addCleanup(p.stop)
        p = patch.dict('sys.modules', {'managed_relay': self.existing}); p.start(); self.addCleanup(p.stop)
        p = patch.object(installer.os, 'geteuid', return_value=0); p.start(); self.addCleanup(p.stop)
        p = patch.object(installer.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout='portal-bitrate-nfq\n')); p.start(); self.addCleanup(p.stop)

    def test_running_relay_is_never_overwritten(self):
        self.existing.transport.HANDLE.touch()
        with self.assertRaises(RuntimeError):
            installer.install()
        self.assertEqual(self.target.read_text(), 'old manager')
        self.assertFalse(self.extra.exists())

    def test_different_validated_transport_is_refused(self):
        (self.src / 'signed.py').write_text('different')
        with self.assertRaises(RuntimeError):
            installer.install()
        self.assertEqual(self.target.read_text(), 'old manager')

    def test_mid_install_failure_restores_prior_file(self):
        real = installer.os.replace
        count = [0]
        def fail_second(src, dst):
            count[0] += 1
            if count[0] == 2:
                raise OSError('synthetic failure')
            return real(src, dst)
        with patch.object(installer.os, 'replace', side_effect=fail_second):
            with self.assertRaises(OSError):
                installer.install()
        self.assertEqual(self.target.read_text(), 'old manager')
        self.assertFalse(self.extra.exists())

    def test_install_keeps_backup_and_does_not_start_service(self):
        installer.install()
        self.assertEqual(self.target.read_text(), 'x = 1\n')
        self.assertEqual(self.extra.read_text(), 'y = 2\n')
        backups = list(self.backup.rglob('managed_relay.py'))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), 'old manager')
        self.assertEqual(installer.subprocess.run.call_args_list[0].args[0], [installer.RPCD, 'restart'])
        self.assertEqual(installer.subprocess.run.call_args_list[1].args[0], ['ubus', 'list', 'portal-bitrate-nfq'])


if __name__ == '__main__':
    unittest.main()
