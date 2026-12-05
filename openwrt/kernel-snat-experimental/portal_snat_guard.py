"""Constrain a kernel/SNAT transport diagnostic to the owned namespace and device pair."""
import ipaddress
import json
from pathlib import Path
import re
import subprocess

STATE = Path('/tmp/portal-bitrate/namespace.json')
CONFIG = Path('/etc/portal-bitrate/auto-config.json')
TABLE = 'portal_bitrate_snat'


def call(*args, input=None):
    return subprocess.run(args, input=input, text=True, capture_output=True,
                          check=True, timeout=5).stdout


def owned_settings():
    state = json.loads(STATE.read_text())
    current = Path('/proc/self/ns/net').stat()
    identity = [current.st_dev, current.st_ino]
    if identity != state['handle'] or identity == state['host_handle']:
        raise RuntimeError('Paired relay operation refused outside the owned namespace')
    settings = state['settings']
    for key in ('ps5_ip', 'portal_ip'):
        ipaddress.IPv4Address(settings[key])
    if settings['ps5_ip'] == settings['portal_ip']:
        raise RuntimeError('Distinct peers required')
    return settings


def match(left, right):
    return {'match': {'op': '==', 'left': left, 'right': right}}


def expressions(settings, reverse):
    src, dst = ((settings['ps5_ip'], settings['portal_ip']) if reverse else
                (settings['portal_ip'], settings['ps5_ip']))
    return [match({'meta': {'key': 'iifname'}}, 'relay0'),
            match({'meta': {'key': 'oifname'}}, 'relay0'),
            match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, src),
            match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, dst),
            {'counter': None}, {'accept': None}]


def chain_spec():
    return {'family': 'ip', 'table': TABLE, 'name': 'forward',
            'type': 'filter', 'hook': 'forward', 'prio': 0, 'policy': 'drop'}


def normalize_expr(expr):
    return [x for x in expr if 'counter' not in x]


def nat_chain():
    return {'family': 'ip', 'table': TABLE, 'name': 'postrouting',
            'type': 'nat', 'hook': 'postrouting', 'prio': 100, 'policy': 'accept'}


def nat_rule(settings):
    expr = expressions(settings, False)[:-1]
    expr.append({'snat': {'addr': str(ipaddress.IPv4Interface(settings['address']).ip)}})
    return {'family': 'ip', 'table': TABLE, 'chain': 'postrouting', 'expr': expr}


def validate_rules(document, settings):
    entries = document['nftables']
    chains = [x['chain'] for x in entries if 'chain' in x]
    specs = [chain_spec(), nat_chain()]
    if len(chains) != len(specs):
        raise RuntimeError('Unexpected kernel diagnostic chains')
    for spec in specs:
        found = [x for x in chains if x.get('name') == spec['name']]
        if len(found) != 1 or any(found[0].get(k) != v for k, v in spec.items()):
            raise RuntimeError('Kernel diagnostic chain changed')
    rules = [x['rule'] for x in entries if 'rule' in x]
    expected = [{'family': 'ip', 'table': TABLE, 'chain': 'forward',
                 'expr': expressions(settings, reverse)} for reverse in (True, False)] + [nat_rule(settings)]
    if len(rules) != len(expected):
        raise RuntimeError('Unexpected kernel diagnostic rule count')
    for rule, spec in zip(rules, expected):
        if any(rule.get(k) != spec[k] for k in ('family', 'table', 'chain')) or normalize_expr(rule['expr']) != normalize_expr(spec['expr']):
            raise RuntimeError('Kernel diagnostic forwarding/NAT rule changed')


def enrolled(settings):
    config = json.loads(CONFIG.read_text())
    expected = {'interface': 'relay0', 'ps5_ip': settings['ps5_ip'],
                'portal_ip': settings['portal_ip']}
    if config['network'] != expected:
        raise RuntimeError('Namespace and enrolled peers differ')
    for key in ('ps5_mac', 'portal_mac'):
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', config[key]):
            raise RuntimeError('Invalid enrolled peer MAC')
    return config


def initialize():
    settings = owned_settings()
    config = enrolled(settings)
    commands = [{'add': {'table': {'family': 'ip', 'name': TABLE}}},
                {'add': {'chain': chain_spec()}}]
    for reverse in (True, False):
        commands.append({'add': {'rule': {
            'family': 'ip', 'table': TABLE, 'chain': 'forward',
            'expr': expressions(settings, reverse)}}})
    commands.extend([{'add': {'chain': nat_chain()}}, {'add': {'rule': nat_rule(settings)}}])
    call('nft', '-j', '-f', '-', input=json.dumps({'nftables': commands}))
    validate_rules(json.loads(call('nft', '-j', 'list', 'table', 'ip', TABLE)), settings)
    for device in ('ps5', 'portal'):
        call('ip', 'neigh', 'replace', settings[device + '_ip'],
             'lladdr', config[device + '_mac'], 'nud', 'permanent', 'dev', 'relay0')
    # Enable only after installing the default-deny forward chain.
    for name in ('ip_forward', 'conf/relay0/forwarding'):
        Path('/proc/sys/net/ipv4', name).write_text('1\n')
    for scope in ('all', 'relay0'):
        for name in ('send_redirects', 'accept_redirects', 'rp_filter'):
            Path('/proc/sys/net/ipv4/conf', scope, name).write_text('0\n')
    health({'interface': 'relay0', 'ps5_ip': settings['ps5_ip'],
            'portal_ip': settings['portal_ip']})


def health(config):
    settings = owned_settings()
    if config != {'interface': 'relay0', 'ps5_ip': settings['ps5_ip'],
                  'portal_ip': settings['portal_ip']}:
        raise RuntimeError('Paired relay health check has different peers')
    for name in ('ip_forward', 'conf/relay0/forwarding'):
        if Path('/proc/sys/net/ipv4', name).read_text().strip() != '1':
            raise RuntimeError('Paired relay namespace forwarding is disabled')
    validate_rules(json.loads(call('nft', '-j', 'list', 'table', 'ip', TABLE)), settings)
    peers = enrolled(settings)
    neighbors = json.loads(call('ip', '-j', '-4', 'neigh', 'show', 'dev', 'relay0'))
    for device in ('ps5', 'portal'):
        found = [r for r in neighbors if r.get('dst') == settings[device + '_ip']]
        if (len(found) != 1 or found[0].get('lladdr', '').lower() != peers[device + '_mac']
                or 'PERMANENT' not in found[0].get('state', [])):
            raise RuntimeError('Paired relay peer neighbor changed')
