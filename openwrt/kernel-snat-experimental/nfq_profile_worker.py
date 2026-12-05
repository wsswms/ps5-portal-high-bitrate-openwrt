#!/usr/bin/env python3
"""Choose an upstream mutation delta before entering the existing NFQUEUE loop."""
import sys
import nfq_profiles
import nfq_relay


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in nfq_profiles.DELTAS:
        raise SystemExit('Expected a supported profile')
    # The underlying observe baseline is for the 65 configuration and transport;
    # it is not evidence that other profile deltas work on this console.
    profile = sys.argv[1]
    nfq_relay.probe.PATCH_DELTA = nfq_profiles.DELTAS[profile]
    original_atomic = nfq_relay.atomic

    def report_with_profile(path, data):
        if path == nfq_relay.RUNTIME / 'nfq-status.json':
            data = dict(data, mode=profile, transport_gate='65')
        original_atomic(path, data)

    nfq_relay.atomic = report_with_profile
    sys.argv = [str(nfq_relay.__file__), '65']
    nfq_relay.main()


if __name__ == '__main__':
    main()
