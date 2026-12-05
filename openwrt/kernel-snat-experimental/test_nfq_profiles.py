"""The alternate deltas use the existing transport gate and recompute checksums."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from scapy.all import IP, UDP, Raw

import nfq_profiles
import nfq_relay
import nfq_profile_worker

spec = importlib.util.spec_from_file_location('upstream_probe_fixture', str(Path(__file__).resolve().parents[2] / 'tests' / 'test_probe.py'))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class ProfileTests(unittest.TestCase):
    def test_profile_default_and_explicit_ack(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'missing.json'
            self.assertEqual(nfq_profiles.load(path)['profile'], '65')
            for value in ('100', '200'):
                with self.assertRaises(ValueError):
                    nfq_profiles.validate(value, False)
                self.assertEqual(nfq_profiles.validate(value, True)['profile'], value)
            for value in ('', '../65', '300', 65):
                with self.assertRaises(ValueError):
                    nfq_profiles.validate(value, True)

    def test_worker_configures_expected_delta_and_preserves_gate(self):
        original = nfq_relay.probe.PATCH_DELTA
        try:
            for profile, delta in nfq_profiles.DELTAS.items():
                with self.subTest(profile=profile), patch.object(sys, 'argv', ['worker', profile]), \
                        patch.object(nfq_relay, 'atomic') as atomic, patch.object(nfq_relay, 'main') as main:
                    nfq_profile_worker.main()
                    self.assertEqual(nfq_relay.probe.PATCH_DELTA, delta)
                    self.assertEqual(sys.argv[1], '65')
                    main.assert_called_once()
                    nfq_relay.atomic(nfq_relay.RUNTIME / 'nfq-status.json', {'mode': '65'})
                    atomic.assert_called_once_with(nfq_relay.RUNTIME / 'nfq-status.json',
                                                   {'mode': profile, 'transport_gate': '65'})
        finally:
            nfq_relay.probe.PATCH_DELTA = original

    def test_all_profiles_preserve_packet_integrity_and_pair_gate(self):
        data, *_ = fixture.fixture()
        settings = {'portal_ip': '192.0.2.20', 'ps5_ip': '192.0.2.10'}
        frame = bytes(IP(src=settings['portal_ip'], dst=settings['ps5_ip']) /
                      UDP(sport=50000, dport=9296) / Raw(data))
        for profile, delta in nfq_profiles.DELTAS.items():
            with self.subTest(profile=profile), patch.object(nfq_relay.probe, 'PATCH_DELTA', delta):
                changed = nfq_relay.mutate_ip(frame, settings)
                self.assertIsNotNone(changed)
                self.assertEqual(len(changed), len(frame))
                packet = IP(changed)
                raw_udp = bytes(packet[UDP])
                self.assertEqual(nfq_relay.probe.checksum(changed[:20]), 0)
                self.assertEqual(nfq_relay.probe.checksum(changed[12:20] + b'\x00\x11' + len(raw_udp).to_bytes(2, 'big') + raw_udp), 0)
                wrong = bytes(IP(src='192.0.2.99', dst=settings['ps5_ip']) / UDP(sport=50000, dport=9296) / Raw(data))
                self.assertIsNone(nfq_relay.mutate_ip(wrong, settings))


if __name__ == '__main__':
    unittest.main()
