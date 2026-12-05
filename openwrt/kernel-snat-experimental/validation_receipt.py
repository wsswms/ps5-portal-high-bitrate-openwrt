#!/usr/bin/env python3
"""Create local evidence receipts; never upload captures or device configuration."""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import time

import managed_relay as manager
import nfq_relay as nfq
import portal_active_probe as probe


def require_confirmation(message):
    if input(message + ' Type YES to confirm: ').strip() != 'YES':
        raise RuntimeError('User did not confirm; no receipt was saved')


def healthy(mode):
    status = manager.transport.read_json(manager.RUNTIME / 'nfq-status.json')
    if (status.get('state') != 'running' or status.get('mode') != mode
            or status.get('error') or status.get('counts', {}).get('errors', 0)
            or time.time() - status.get('time', 0) > 8):
        raise RuntimeError('Expected an active and healthy NFQUEUE worker')
    if status['fingerprint'] != nfq.fingerprint(asdict(manager.transport.Settings.load())):
        raise RuntimeError('Queue fingerprint does not match current settings and code')
    return status


def observed():
    status = healthy('observe')
    if status.get('counts', {}).get('eligible_startups', 0) < 1:
        raise RuntimeError('No eligible fresh startup packet was observed')
    require_confirmation('Did this unmodified session have working picture AND controls?')
    receipt = {'fingerprint': status['fingerprint'], 'human_picture_controls': True,
               'eligible_startups': status['counts']['eligible_startups'], 'errors': 0}
    manager.transport.atomic(manager.RUNTIME / 'nfq-validated.json', receipt)
    print('Saved a temporary receipt on this router, valid only for the current code and settings.')


def target_events(path, settings):
    # Capture at relay0 ingress before reverse NAT, not from an unrelated host.
    from scapy.all import IP, UDP, PcapReader
    from scapy.layers.inet import defragment
    relay = settings.address.split('/')[0]
    packets = []
    with PcapReader(str(path)) as source:
        for packet in source:
            if IP in packet and packet[IP].src == settings.ps5_ip and packet[IP].dst == relay:
                packets.append(packet)
    events = []
    for packet in defragment(packets):
        if UDP in packet and packet[UDP].sport == 9296:
            probe.observe(bytes(packet[UDP].payload), events)
    confirmation = probe.TargetConfirmation()
    confirmation.modified()
    targets = []
    for event in events:
        confirmation.observe(event)
        if event['type'] == 'CONNECTIONQUALITY' and event.get('target_bitrate_raw') is not None:
            targets.append(event['target_bitrate_raw'])
    if not confirmation.ready:
        raise RuntimeError('Capture lacks accepted BANG, STREAMINFO and three consecutive high target reports')
    return targets


def direct_65_worker(pid):
    # The managed multi-profile worker deliberately reuses the original
    # NFQUEUE "65" transport gate.  It may be running another mutation delta,
    # so only a directly launched 65 worker can create the 65 receipt.
    cmdline = Path('/proc', str(pid), 'cmdline').read_bytes().split(b'\0')
    return any(Path(os.fsdecode(arg)).name == 'nfq_relay.py' for arg in cmdline if arg)


def active(path):
    status = healthy('65')
    if not direct_65_worker(status['pid']):
        raise RuntimeError('65 Mbps validation requires a directly launched nfq_relay.py worker')
    if status.get('counts', {}).get('modified', 0) < 1:
        raise RuntimeError('No startup was modified during this queue session')
    receipt = manager.transport.read_json(manager.RUNTIME / 'nfq-validated.json')
    if receipt.get('fingerprint') != status['fingerprint']:
        raise RuntimeError('Observe receipt and active queue do not match')
    settings = manager.transport.Settings.load()
    targets = target_events(path, settings)
    require_confirmation('Was this a FRESH capture of the modified session with working picture AND controls?')
    receipt.update(confirmed_target_bps=min(t for t in targets if t >= 50000000),
                   target_samples=sum(t >= 50000000 for t in targets),
                   transport_sha256={name: manager.digest(manager.ROOT / name) for name in manager.CORE},
                   enrollment_sha256=manager.digest(manager.transport.PERSIST / 'auto-config.json'))
    manager.validate(receipt, settings)
    manager.transport.atomic(manager.RECEIPT, receipt)
    print('Saved local managed-service receipt. High target reports:', receipt['target_samples'])
    print('The capture may contain private traffic and must remain local.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('observe', 'active'))
    parser.add_argument('--pcap', type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise RuntimeError('Run as root on the router')
    os.umask(0o077)
    if args.action == 'observe':
        observed()
    else:
        if args.pcap is None or not args.pcap.is_file():
            parser.error('active requires an existing fresh --pcap')
        active(args.pcap)


if __name__ == '__main__':
    main()
