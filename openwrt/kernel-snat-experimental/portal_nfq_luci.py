#!/usr/bin/env python3
"""Fixed-operation rpcd API for the experimental SNAT service."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import managed_relay as manager
import nfq_profiles

SERVICE = '/etc/init.d/portal-bitrate-nfq'
RUNTIME = manager.RUNTIME
METHODS = {'status': {}, 'profile': {'profile': '', 'experimental': 0},
           'autostart': {'enabled': 0}, 'start': {'disconnected': 0},
           'stop': {'disconnected': 0}}


def command(*args, check=True):
    result = subprocess.run(list(args), capture_output=True, text=True, timeout=15)
    if check and result.returncode:
        raise RuntimeError('服务操作失败，请查看系统日志。')
    return result


def valid(method, request):
    if method not in METHODS or not isinstance(request, dict):
        raise ValueError('无效操作。')
    request = {k: v for k, v in request.items() if k != 'ubus_rpc_session'}
    if set(request) != set(METHODS[method]):
        raise ValueError('参数不完整。')
    if method == 'profile':
        if type(request['experimental']) is not int or request['experimental'] not in (0, 1):
            raise ValueError('实验档位确认无效。')
        nfq_profiles.validate(request['profile'], bool(request['experimental']))
    if method == 'autostart' and (type(request['enabled']) is not int or request['enabled'] not in (0, 1)):
        raise ValueError('自启设置无效。')
    if method in ('start', 'stop') and (type(request['disconnected']) is not int or request['disconnected'] != 1):
        raise ValueError('请先断开串流并确认。')
    return request


@contextmanager
def control_lock():
    RUNTIME.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (RUNTIME / 'nfq-ui.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def receipt_valid():
    try:
        manager.validate(manager.transport.read_json(manager.RECEIPT), manager.transport.Settings.load())
        return True
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        return False


def status():
    state = manager.load_status()
    selected = nfq_profiles.load()
    current = state.get('state')
    running = current == 'running'
    busy = current in ('starting', 'running', 'stopping')
    # The manager status file may not exist yet while another relay owns it.
    namespace = manager.transport.HANDLE.exists()
    lock_present = manager.transport.ENGINE_LOCK.exists()
    # Do not treat the guardian's normal in-use marker as an error during a run.
    recovery = bool((state.get('recovery_required') or (RUNTIME / 'recovery-required').exists()) and not busy)
    return {'ok': True, 'state': current, 'running': running, 'busy': busy,
            'namespace_present': namespace, 'lock_present': lock_present,
            'recovery_required': recovery, 'selected_profile': selected['profile'],
            'running_profile': state.get('profile') if busy else None,
            'experimental': selected['profile'] != '65',
            'validated_transport_65': receipt_valid(),
            'autostart': command(SERVICE, 'enabled', check=False).returncode == 0,
            'modified': state.get('queue', {}).get('counts', {}).get('modified', 0),
            'error': state.get('error'),
            'original_enabled': manager.transport.uci_get('enabled', '0') != '0'}


def require_idle(state):
    if state['busy'] or state['namespace_present'] or state['lock_present'] or state['recovery_required']:
        raise RuntimeError('中继仍在运行或恢复中，请先停止并等待恢复完成。')


def dispatch(method, request):
    request = valid(method, request)
    if method == 'status':
        return status()
    with control_lock():
        state = status()
        if method == 'profile':
            require_idle(state)
            value = nfq_profiles.validate(request['profile'], bool(request['experimental']))
            manager.transport.atomic(nfq_profiles.PROFILE_FILE, value)
        elif method == 'autostart':
            command(SERVICE, 'enable' if request['enabled'] else 'disable')
        elif method == 'start':
            require_idle(state)
            if state['original_enabled']:
                raise RuntimeError('原版服务已启用，请先关闭原版服务及自启。')
            if not state['validated_transport_65']:
                raise RuntimeError('未找到匹配的 65 Mbps 中继验证记录，请先按文档完成验证。')
            old = manager.load_status()
            old_id = (old.get('pid'), old.get('identity'))
            command(SERVICE, 'start')
            # Wait for readiness only; a healthy session is never stopped by a timer.
            end = time.monotonic() + 25
            while time.monotonic() < end:
                now = manager.load_status()
                if (now.get('pid'), now.get('identity')) != old_id:
                    if now.get('state') == 'running':
                        return {'ok': True, 'message': '服务已就绪。请重新连接 Portal。'}
                    if now.get('state') in ('failed', 'manager_exited_check_recovery'):
                        raise RuntimeError(now.get('error') or '服务启动失败，请检查恢复状态。')
                time.sleep(.25)
            raise RuntimeError('启动状态尚未确认，请刷新状态；不要重复启动。')
        elif method == 'stop':
            if not state['busy']:
                raise RuntimeError('当前没有可停止的独立服务。')
            command(SERVICE, 'stop')
            return {'ok': True, 'message': '已请求停止，请等待网络恢复完成。'}
        return {'ok': True}


def main():
    os.umask(0o077)
    if os.geteuid() != 0:
        raise RuntimeError('rpcd must run as root')
    if sys.argv[1:] == ['list']:
        print(json.dumps(METHODS))
        return
    if len(sys.argv) != 3 or sys.argv[1] != 'call':
        raise ValueError('Invalid rpcd invocation')
    try:
        request = json.loads(sys.stdin.read(8193) or '{}')
        print(json.dumps(dispatch(sys.argv[2], request), ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
