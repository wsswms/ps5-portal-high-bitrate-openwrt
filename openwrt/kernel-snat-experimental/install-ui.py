#!/usr/bin/env python3
"""Install only the SNAT control page onto an already validated stopped relay."""
from contextlib import ExitStack
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

SRC = Path(__file__).resolve().parent
APP = Path('/opt/portal-bitrate-kernel-snat')
RUN = Path('/tmp/portal-bitrate')
OPENWRT_RELEASE = Path('/etc/openwrt_release')
INIT_SERVICE = Path('/etc/init.d/portal-bitrate-nfq')
HOST_LINK = Path('/sys/class/net/pb-host')
BACKUP_DIR = Path('/root')
RPCD = '/etc/init.d/rpcd'
FILES = {
    'managed_relay.py': (APP / 'managed_relay.py', 0o600),
    'nfq_profiles.py': (APP / 'nfq_profiles.py', 0o600),
    'nfq_profile_worker.py': (APP / 'nfq_profile_worker.py', 0o600),
    'portal_nfq_luci.py': (APP / 'portal_nfq_luci.py', 0o600),
    'validation_receipt.py': (APP / 'validation_receipt.py', 0o600),
    'luci/root/usr/libexec/rpcd/portal-bitrate-nfq': (Path('/usr/libexec/rpcd/portal-bitrate-nfq'), 0o755),
    'luci/root/usr/share/rpcd/acl.d/luci-app-portal-bitrate-nfq.json': (Path('/usr/share/rpcd/acl.d/luci-app-portal-bitrate-nfq.json'), 0o644),
    'luci/root/usr/share/luci/menu.d/luci-app-portal-bitrate-nfq.json': (Path('/usr/share/luci/menu.d/luci-app-portal-bitrate-nfq.json'), 0o644),
    'luci/htdocs/luci-static/resources/view/portal-bitrate/nfq.js': (Path('/www/luci-static/resources/view/portal-bitrate/nfq.js'), 0o644),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def install():
    if os.geteuid() != 0 or not OPENWRT_RELEASE.exists():
        raise RuntimeError('Run as root on OpenWrt')
    if not (APP / 'managed_relay.py').exists() or not INIT_SERVICE.exists():
        raise RuntimeError('The previously validated SNAT service must already be installed')
    os.umask(0o077)
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    sys.path.insert(0, str(APP))
    import managed_relay as existing
    with ExitStack() as stack:
        for name in ('nfq-ui.lock', 'manager.lock', 'supervisor.lock'):
            lock = stack.enter_context((RUN / name).open('a'))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('Stop the running relay and wait for recovery before installing') from None
        if (existing.transport.HANDLE.exists() or existing.transport.ENGINE_LOCK.exists()
                or (RUN / 'recovery-required').exists() or HOST_LINK.exists()):
            raise RuntimeError('Relay or recovery is still present; leave it intact and stop first')
        # No baseline forgery or silent migration: every verified engine file must match.
        existing.validate(existing.transport.read_json(existing.RECEIPT), existing.transport.Settings.load())
        for name in existing.CORE:
            if digest(SRC / name) != digest(APP / name):
                raise RuntimeError('Validated transport code differs; revalidate before installing')
        for source, (target, _) in FILES.items():
            content = (SRC / source).read_bytes()
            if source.endswith('.py'):
                compile(content, source, 'exec')
            if target.is_symlink() or (target.exists() and not target.is_file()):
                raise RuntimeError('Refusing to overwrite a non-regular target: ' + str(target))
        backup = Path(tempfile.mkdtemp(prefix='portal-bitrate-nfq-ui-', dir=str(BACKUP_DIR)))
        backup.chmod(0o700)
        applied = []
        try:
            for source, (target, mode) in FILES.items():
                target.parent.mkdir(parents=True, exist_ok=True)
                prior = backup / str(target).lstrip('/')
                existed = target.exists()
                if existed:
                    prior.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target, prior)
                fd, temp = tempfile.mkstemp(prefix='.portal-nfq-', dir=str(target.parent))
                try:
                    with os.fdopen(fd, 'wb') as dest:
                        dest.write((SRC / source).read_bytes())
                    os.chmod(temp, mode)
                    os.replace(temp, target)
                finally:
                    if os.path.exists(temp):
                        os.unlink(temp)
                applied.append((target, prior, existed))
        except BaseException:
            for target, prior, existed in reversed(applied):
                if existed:
                    shutil.copy2(prior, target)
                else:
                    target.unlink(missing_ok=True)
            raise
    # Some rpcd versions remove executable registrations on reload without
    # re-registering them. Restart and verify registration, without starting the relay.
    result = subprocess.run([RPCD, 'restart'], capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError('Files installed, but rpcd restart failed; inspect the router before use. Backup: ' + str(backup))
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = subprocess.run(['ubus', 'list', 'portal-bitrate-nfq'], capture_output=True, text=True, timeout=5)
        if result.returncode == 0 and result.stdout.strip() == 'portal-bitrate-nfq':
            break
        time.sleep(0.5)
    else:
        raise RuntimeError('Files installed, but rpcd did not register the control service. Backup: ' + str(backup))
    print('Installed without starting the relay or changing autostart. Backup:', backup)
    print('Open LuCI: Services -> PS Portal 内核中继')


if __name__ == '__main__':
    try:
        install()
    except Exception as exc:
        print('Install failed:', str(exc), file=sys.stderr)
        sys.exit(1)
