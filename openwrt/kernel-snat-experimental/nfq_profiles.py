"""Explicit profiles for the SNAT relay; higher profiles remain experimental."""
import json
from pathlib import Path

PROFILE_FILE = Path('/etc/portal-bitrate/nfq-profile.json')
DELTAS = {'65': b'\x04', '100': bytes.fromhex('03501b0005'),
          '150': bytes.fromhex('0300550004'),
          '200': bytes.fromhex('00501b0005')}


def validate(profile, experimental):
    if not isinstance(profile, str) or profile not in DELTAS:
        raise ValueError('不支持该码率档位。')
    if type(experimental) is not bool:
        raise ValueError('实验档位确认无效。')
    if profile != '65' and not experimental:
        raise ValueError('该档位尚未实机验证，请先确认实验风险。')
    return {'profile': profile, 'experimental_acknowledged': experimental if profile != '65' else False}


def load(path=None):
    path = PROFILE_FILE if path is None else path
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return validate('65', False)
    if not isinstance(data, dict) or set(data) != {'profile', 'experimental_acknowledged'}:
        raise ValueError('码率配置无效。')
    return validate(data['profile'], data['experimental_acknowledged'])
