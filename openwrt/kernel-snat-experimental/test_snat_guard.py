import copy
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
import portal_snat_guard as guard

SETTINGS={'ps5_ip':'192.0.2.10','portal_ip':'192.0.2.20','address':'192.0.2.250/24'}

class GuardTests(unittest.TestCase):
 def document(self):
  return {'nftables':[{'chain':guard.chain_spec()}]+[
   {'rule':{'family':'ip','table':guard.TABLE,'chain':'forward','expr':guard.expressions(SETTINGS,r)}} for r in (True,False)
  ]+[{'chain':guard.nat_chain()},{'rule':guard.nat_rule(SETTINGS)}]}
 def test_pair_only_and_snat_address(self):
  d=self.document();guard.validate_rules(d,SETTINGS)
  self.assertEqual(d['nftables'][0]['chain']['policy'],'drop')
  self.assertEqual(d['nftables'][-1]['rule']['expr'][-1],{'snat':{'addr':'192.0.2.250'}})
  for row in (d['nftables'][1],d['nftables'][2]):
   self.assertEqual(row['rule']['expr'][-1],{'accept':None})
 def test_widening_or_retargeting_rejected(self):
  changes=[lambda d:d['nftables'][0]['chain'].update(policy='accept'),
   lambda d:d['nftables'][-1]['rule']['expr'][-1]['snat'].update(addr='192.0.2.1'),
   lambda d:d['nftables'][-1]['rule']['expr'].pop(2),
   lambda d:d['nftables'].append(copy.deepcopy(d['nftables'][-1]))]
  for change in changes:
   d=self.document();change(d)
   with self.assertRaises(RuntimeError):guard.validate_rules(d,SETTINGS)
 def test_counters_do_not_change_rules(self):
  d=self.document()
  for row in d['nftables']:
   if 'rule' in row:row['rule']['expr'][-2]={'counter':{'packets':2,'bytes':120}}
  guard.validate_rules(d,SETTINGS)
 def test_host_namespace_refused(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp)/'ns.json';p.write_text(json.dumps({'handle':[3,4],'host_handle':[1,2],'settings':SETTINGS}))
   with patch.object(guard,'STATE',p),patch.object(Path,'stat',return_value=types.SimpleNamespace(st_dev=1,st_ino=2)):
    with self.assertRaises(RuntimeError):guard.owned_settings()
if __name__=='__main__':unittest.main()
