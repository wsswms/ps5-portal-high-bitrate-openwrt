#!/usr/bin/env python3
"""Manage the validated kernel/SNAT transport and 65 Mbps NFQUEUE worker.

No session timer and no automatic restart. Stop the queue before ARP recovery.
The original upstream service remains disabled and is not replaced.
"""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from dataclasses import asdict

import nfq_relay as nfq
import nfq_profiles
import portal_openwrt as transport

ROOT = Path(__file__).resolve().parent
RUNTIME = transport.RUNTIME
RECEIPT = transport.PERSIST / 'nfq-validated.json'
STATUS = RUNTIME / 'manager-status.json'
CORE = ('nfq_relay.py', 'portal_snat_guard.py', 'portal_openwrt.py',
        'portal_auto.py', 'portal_auto_platform.py', 'portal_active_probe.py',
        'portal_capture.py', 'protocol.py', 'portal_egress_witness.py')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(receipt, settings):
    if settings.profile != '65':
        raise RuntimeError('Only the locally validated 65 Mbps profile is supported')
    if (receipt.get('fingerprint') != nfq.fingerprint(asdict(settings))
            or receipt.get('human_picture_controls') is not True
            or receipt.get('eligible_startups', 0) < 1
            or receipt.get('errors') != 0
            or receipt.get('confirmed_target_bps', 0) < 50000000):
        raise RuntimeError('Matching human and PS5 validation is required')
    if receipt.get('transport_sha256') != {name: digest(ROOT / name) for name in CORE}:
        raise RuntimeError('Transport code changed; repeat validation')
    if receipt.get('enrollment_sha256') != digest(transport.PERSIST / 'auto-config.json'):
        raise RuntimeError('Enrolled devices changed; repeat validation')
    return receipt


def parent_death_signal(expected_parent):
    """Called in a fresh child before exec; never used as Popen preexec_fn."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'Cannot set parent-death signal')
    if os.getppid() != expected_parent:
        raise RuntimeError('Manager disappeared before transport startup')


def live(pid, identity):
    try:
        return nfq.process_identity(pid) == identity
    except (FileNotFoundError, ProcessLookupError):
        return False


def load_status():
    if not STATUS.exists():
        return {'state': 'not_started'}
    result = transport.read_json(STATUS)
    if result.get('state') in ('starting', 'running', 'stopping') and not live(
            result['pid'], result['identity']):
        result['state'] = 'manager_exited_check_recovery'
    for label, name in (('queue', 'nfq-status.json'), ('transport', 'status.json'),
                        ('recovery', 'recovery.json')):
        path = RUNTIME / name
        if path.exists():
            result[label] = transport.read_json(path)
    result['namespace_present'] = transport.HANDLE.exists()
    result['recovery_required'] = (RUNTIME / 'recovery-required').exists()
    return result


def run():
    if os.geteuid() != 0:
        raise RuntimeError('Run as root')
    os.umask(0o077)
    RUNTIME.mkdir(exist_ok=True, parents=True, mode=0o700)
    with (RUNTIME / 'manager.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        settings = transport.Settings.load()
        receipt = validate(transport.read_json(RECEIPT), settings)
        if transport.uci_get('enabled', '0') != '0':
            raise RuntimeError('Disable the original portal-bitrate service first')
        if transport.HANDLE.exists() or transport.ENGINE_LOCK.exists():
            raise RuntimeError('A relay or recovery is already present; do not overlap')
        transport.atomic(RUNTIME / 'nfq-validated.json', receipt)
        profile = nfq_profiles.load()['profile']
        state = {'state': 'starting', 'pid': os.getpid(),
                 'identity': nfq.process_identity(os.getpid()), 'profile': profile,
                 'started': time.time(), 'error': None}
        stopping = False
        base = worker = None

        def stop(*_):
            nonlocal stopping
            stopping = True

        def report(value):
            state['state'] = value
            state['time'] = time.time()
            transport.atomic(STATUS, state)

        def await_ready(predicate, children, seconds=25):
            # Startup health deadline only; it never ends a healthy session.
            end = time.monotonic() + seconds
            while not stopping:
                if any(p.poll() is not None for p in children):
                    raise RuntimeError('Child exited before readiness')
                if predicate():
                    return True
                if time.monotonic() >= end:
                    raise RuntimeError('Startup readiness failed')
                time.sleep(.2)
            return False

        def transport_ready():
            try:
                status = transport.read_json(RUNTIME / 'status.json')
                engine = int((RUNTIME / 'engine-pid').read_text())
                stat = Path('/proc', str(engine), 'stat').read_text().rsplit(')', 1)[1].split()
                return status.get('state') == 'running' and status.get('pid') == engine and int(stat[1]) == base.pid
            except (FileNotFoundError, ValueError):
                return False

        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, stop)
        report('starting')
        try:
            base = subprocess.Popen([sys.executable, '-u', str(Path(__file__).resolve()),
                                     '_transport', '--parent', str(os.getpid())], start_new_session=True)
            state['transport_pid'] = base.pid
            if not await_ready(transport_ready, [base]):
                return 0
            worker = subprocess.Popen(['ip', 'netns', 'exec', transport.NS, sys.executable,
                                       '-u', str(ROOT / 'nfq_profile_worker.py'), profile], start_new_session=True)
            state['queue_pid'] = worker.pid

            def queue_ready():
                path = RUNTIME / 'nfq-status.json'
                if not path.exists():
                    return False
                q = transport.read_json(path)
                return q.get('pid') == worker.pid and q.get('mode') == profile and q.get('state') == 'running'

            if not await_ready(queue_ready, [base, worker]):
                return 0
            report('running')
            print(profile + ' Mbps READY: connect Portal; no automatic session timeout.', flush=True)
            while not stopping:
                if base.poll() is not None or worker.poll() is not None:
                    raise RuntimeError('Relay component exited; restoring the direct path')
                q = transport.read_json(RUNTIME / 'nfq-status.json')
                if q.get('pid') != worker.pid or q.get('error') or time.time() - q['time'] > 8:
                    raise RuntimeError('Queue heartbeat failed; restoring the direct path')
                time.sleep(.5)
        except Exception as exc:
            state['error'] = str(exc)
            print('Manager error: ' + str(exc), flush=True)
        finally:
            report('stopping')
            try:
                if worker is not None and worker.poll() is None:
                    worker.terminate()
                    try:
                        worker.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        # Closing this queue leaves bypass enabled; it owns no ARP recovery.
                        worker.kill()
                        worker.wait(timeout=5)
            except Exception as exc:
                state['error'] = 'Queue cleanup: ' + str(exc)
            finally:
                # Recovery must still be requested if queue cleanup itself fails.
                if base is not None and base.poll() is None:
                    base.terminate()
                    try:
                        base.wait(timeout=95)
                    except subprocess.TimeoutExpired:
                        state['error'] = 'Transport recovery pending; namespace deliberately retained'
            if transport.HANDLE.exists() or (RUNTIME / 'recovery-required').exists():
                state['error'] = state['error'] or 'Recovery incomplete; inspect before restarting'
            report('failed' if state['error'] else 'stopped')
        return 1 if state['error'] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'status', '_transport'))
    parser.add_argument('--parent', type=int)
    args = parser.parse_args()
    if args.action == 'status':
        print(json.dumps(load_status(), indent=2))
        return 0
    if args.action == '_transport':
        if not args.parent:
            parser.error('A manager parent PID is required')
        parent_death_signal(args.parent)
        os.execv(sys.executable, [sys.executable, '-u', str(ROOT / 'portal_openwrt.py'), 'baseline', '--hold'])
    return run()


if __name__ == '__main__':
    sys.exit(main())
