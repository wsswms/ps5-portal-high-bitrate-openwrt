"""Verify fresh-session evidence gating using synthetic, documentation-only addresses."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from scapy.all import IP, UDP, Raw, wrpcap

import portal_openwrt
import validation_receipt as validation

SETTINGS = portal_openwrt.Settings('br-lan', '192.0.2.250/24', '192.0.2.10', '192.0.2.20', '65')


def event(data, output):
    events = {
        b'accept': {'type': 'BANG', 'key_accepted': 1, 'version_accepted': 1},
        b'reject': {'type': 'BANG', 'key_accepted': 0, 'version_accepted': 1},
        b'stream': {'type': 'STREAMINFO'},
        b'high': {'type': 'CONNECTIONQUALITY', 'target_bitrate_raw': 63000000},
        b'low': {'type': 'CONNECTIONQUALITY', 'target_bitrate_raw': 24000000},
    }
    output.append(events[data])


class ReceiptEvidenceTests(unittest.TestCase):
    def test_managed_multirate_worker_cannot_generate_65_receipt(self):
        with patch.object(Path, 'read_bytes', return_value=b'python3\0/opt/relay/nfq_profile_worker.py\0' + b'100\0'):
            self.assertFalse(validation.direct_65_worker(123))
        with patch.object(Path, 'read_bytes', return_value=b'python3\0/opt/relay/nfq_relay.py\0' + b'65\0'):
            self.assertTrue(validation.direct_65_worker(123))

    def capture(self, payloads, destination='192.0.2.250'):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'synthetic.pcap'
        packets = [IP(src='192.0.2.10', dst=destination)/UDP(sport=9296, dport=50000)/Raw(data)
                   for data in payloads]
        wrpcap(str(path), packets)
        return path

    def check(self, payloads, destination='192.0.2.250'):
        with patch.object(validation.probe, 'observe', side_effect=event):
            return validation.target_events(self.capture(payloads, destination), SETTINGS)

    def test_accept_stream_three_high_targets(self):
        self.assertEqual(self.check([b'accept', b'stream', b'high', b'high', b'high']),
                         [63000000] * 3)

    def test_rejects_missing_or_unaccepted_handshake(self):
        for prefix in ([], [b'reject', b'stream'], [b'accept']):
            with self.subTest(prefix=prefix), self.assertRaises(RuntimeError):
                self.check(prefix + [b'high'] * 3)

    def test_requires_consecutive_reports_from_relay_pair(self):
        with self.assertRaises(RuntimeError):
            self.check([b'accept', b'stream', b'high', b'low', b'high', b'high'])
        with self.assertRaises(RuntimeError):
            self.check([b'accept', b'stream', b'high', b'high', b'high'], '192.0.2.99')


if __name__ == '__main__':
    unittest.main()
