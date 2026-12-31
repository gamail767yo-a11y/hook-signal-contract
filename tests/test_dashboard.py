"""Standalone synthetic public report + actual integrated composition tests."""
import copy, hashlib, json, re, shutil, subprocess, tempfile, unittest, base64
from pathlib import Path
from hook_signal_gate import dashboard as d

KEY=b'view-fixture-key'.ljust(32,b'!')
ROOT=Path(__file__).resolve().parents[1]

def alias(domain, digit='a'): return 'hs-'+domain+'-'+digit*64

def stream(n, total=None, truncated=False): return dict(observed_bytes=n,total_bytes=n if total is None and not truncated else total,truncated=truncated)

def fixture(variant='observed'):
 r=dict(source='stdout_additional_context',destination='model_context',bytes=22,chars=22,utf16_units=22)
 er={**r,'route_alias':alias('route'),'signal_alias':alias('signal')}
 c=dict(status='valid',capture_alias=alias('capture'),event='PostToolUse',mode='sync',profile='modeled_target',platform='linux',process_state='completed',exit_code=0,output_shape='structured',duration_ms=100,stdout=stream(99),stderr=stream(0))
 p=dict(status='eligible_signal',reason='posttooluse_exit0_json_routes',routes=[r])
 e=dict(schema=d.EVIDENCE_SCHEMA,mode='offline_fixture',simulated=True,verdict='PASS',receipt_status='observed_fixture',reason='current_fixture_host_receipt',capture_status='valid',policy_status=p['status'],policy_reason=p['reason'],predicted_route_count=1,observed_route_count=1,predicted_routes=[er],observed_route=copy.deepcopy(er),host_observed_fixture=True,all_predicted_routes_observed_fixture=True,actual_delivery='unknown',model_comprehension='unknown',scope_alias=alias('scope'),capture_alias=alias('capture'),lifecycle_alias=alias('lifecycle'),receipt_alias=alias('receipt'),**{k:False for k in d.EVIDENCE_FLAGS},**{k:k in {'registered','started','ran','emitted','current_completion'} for k in d.LIFECYCLE_FLAGS})
 status='OBSERVED_SYNTHETIC'
 def hold(reason):
  e.update(verdict='HOLD',receipt_status=d.REASON_STATUS[reason],reason=reason,observed_route_count=0,observed_route=None,receipt_alias=None,host_observed_fixture=False,all_predicted_routes_observed_fixture=False)
 def policy(s,reason):
  p.update(status=s,reason=reason,routes=[]);e.update(policy_status=s,policy_reason=reason,predicted_routes=[],predicted_route_count=0)
 if variant=='two-routes':
  second=dict(source='stdout_system_message',destination='user_warning',bytes=8,chars=8,utf16_units=8)
  p['routes'].append(second);e['predicted_routes'].append({**second,'route_alias':alias('route','b'),'signal_alias':alias('signal','b')});e.update(predicted_route_count=2,all_predicted_routes_observed_fixture=False)
 elif variant in {'missing','stale','replayed','foreign'}:
  reason={'missing':'host_receipt_missing','stale':'receipt_stale','replayed':'receipt_replayed','foreign':'receipt_binding_mismatch'}[variant];hold(reason);status='PREDICTED_ONLY' if variant=='missing' else 'HOLD'
 elif variant=='not-routed':
  hold('policy_not_eligible');policy('not_routed','exit0_stderr_not_routed');c.update(output_shape='empty',stdout=stream(0),stderr=stream(27));status='NOT_ROUTED'
 elif variant=='pending':
  hold('deferred_lifecycle');policy('unknown','async_not_modeled');c.update(mode='async',process_state='pending',exit_code=None,output_shape='unavailable',duration_ms=None,stdout=stream(0));e.update(ran=False,emitted=False,current_completion=False,pending=True,deferred=True);status='PENDING'
 elif variant=='truncated':
  hold('capture_truncated');policy('unknown','capture_incomplete');c.update(output_shape='capture_truncated',stdout=stream(32,2147,True));e.update(truncated=True,current_completion=False);status='HOLD'
 elif variant=='unsupported':
  hold('lifecycle_incomplete');policy('unknown','capture_unsupported');c.update(status='unsupported',profile='unknown',output_shape=None);e.update(capture_status='unsupported',current_completion=False);status='HOLD'
 elif variant=='unbound':
  hold('capture_binding_mismatch');policy('unknown','binding_mismatch');c.update(status='binding_mismatch',capture_alias=None,process_state=None,exit_code=None,output_shape=None,duration_ms=None,stdout=None,stderr=None);e.update(ran=False,emitted=False,current_completion=False);status='HOLD'
 elif variant=='late':
  hold('late_lifecycle');policy('unknown','async_not_modeled');c.update(mode='async');e.update(late=True,current_completion=False);status='HOLD'
 elif variant!='observed': raise ValueError(variant)
 return dict(schema=d.SCHEMA,mode='offline_fixture',status=status,reason=e['reason'],authorized=False,live_ready=False,actual_host_observed=False,model_comprehension='UNKNOWN',capture=c,protocol=p,evidence=e)

VARIANTS=('observed','two-routes','missing','stale','replayed','foreign','not-routed','pending','truncated','unsupported','unbound','late')

def model(r):return d.normalize_public_report(r,alias_key=KEY)

def rendered(r):return d.render_signal_report(r,alias_key=KEY)

class DashboardTests(unittest.TestCase):
 def test_all_fixture_states(self):
  for v in VARIANTS:
   with self.subTest(v=v):
    r=fixture(v);m=model(r);self.assertEqual(m['status'],r['status']);self.assertEqual(len(m['stages']),6);self.assertEqual(m['stages'][-1]['status'],'Unknown');self.assertFalse(m['actual_host_observed']);self.assertFalse(m['authorized']);self.assertEqual(m['model_comprehension'],'UNKNOWN')
    self.assertIn('No model',m['stages'][-1]['note']);self.assertNotIn('actual host delivered',json.dumps(m).lower())
 def test_one_of_two_receipts(self):
  m=model(fixture('two-routes'));self.assertEqual(len(m['predicted_routes']),2);self.assertIsNotNone(m['observed_route']);self.assertIn(['All predicted routes observed','No — only the selected route is observed'],m['receipt_rows'])
  self.assertIn('prediction',m['stages'][3]['tone']);self.assertNotEqual(m['stages'][-1]['tone'],'good')
 def test_touch_targets_and_static_authority(self):
  css=(d.STATIC/'signal.css').read_text();h=rendered(fixture());self.assertIn('.filters button{min-height:44px;min-width:44px',css);self.assertIn('nav a{display:flex;align-items:center;min-height:44px;min-width:44px',css);self.assertIn('button,.back{min-height:44px;min-width:44px',css)
  self.assertIn('disabled>Live agent unavailable',h);self.assertIn('No real agent, host',h)
 def test_aliases_and_no_raw_output_or_network(self):
  r=fixture('two-routes');h=rendered(r);m=model(r)
  for value in [r['evidence'][k] for k in d.EVIDENCE_ALIASES]+[x[k] for x in r['evidence']['predicted_routes'] for k in ('route_alias','signal_alias')]:self.assertNotIn(value,h)
  self.assertNotEqual(m,d.normalize_public_report(r,alias_key=b'k'*32));self.assertEqual(m,model(r))
  self.assertNotIn(KEY.decode(),h);self.assertNotIn('https://',h);self.assertIn("connect-src 'none'",h);self.assertIn("object-src 'none'",h);self.assertIn("form-action 'none'",h)
  script=(d.STATIC/'signal.js').read_text();self.assertIn('textContent',script);self.assertNotIn('innerHTML',script);self.assertNotRegex(script,r'\b(fetch|WebSocket|eval|XMLHttpRequest|localStorage)\s*\(')
  self.assertIn('sha256-'+base64.b64encode(hashlib.sha256(script.encode()).digest()).decode(),h)
 def test_missing_loss_and_not_routed(self):
  m=model(fixture('missing'));self.assertIn('Loss is not proven',m['reason_label']);self.assertIsNone(m['observed_route']);self.assertIn('absence of receipt does not prove loss',str(m['receipt_rows']))
  m=model(fixture('not-routed'));self.assertEqual(m['stages'][2]['status'],'Bytes captured');self.assertEqual(m['stages'][3]['status'],'No modeled route');self.assertIsNone(m['observed_route']);self.assertFalse(m['actual_host_observed'])
 def test_unknown_and_truncation(self):
  m=model(fixture('unbound'));self.assertTrue(all(x is None for x in m['capture_counts'].values()));self.assertIn(['stdout captured bytes','Unknown'],m['stages'][2]['rows'])
  m=model(fixture('unsupported'));self.assertIn(['Output shape','Unknown'],m['stages'][2]['rows']);self.assertIn(['stdout captured bytes','99 B'],m['stages'][2]['rows']);self.assertEqual(m['stages'][3]['status'],'Unknown')
  m=model(fixture('truncated'));self.assertEqual(m['stages'][2]['status'],'Truncated');self.assertEqual(m['status'],'HOLD')
  m=model(fixture('pending'));self.assertEqual(m['stages'][1]['status'],'Deferred');self.assertNotEqual(m['stages'][1]['tone'],'good')
 def test_forbidden_metadata_and_status(self):
  for path,value in [(('capture','raw_stdout'),'SECRET <script>alert(1)</script>'),(('capture','profile'),'token:/secret/path'),(('protocol','reason'),'run a command'),(('evidence','scope_alias'),'raw-token:some-secret'),(('evidence','model_comprehension'),'known'),(('evidence','host_authenticated'),True),(('actual_host_observed',),True),(('authorized',),True),(('model_comprehension',),'KNOWN'),(('status',),'PASS')]:
   r=fixture();x=r
   for k in path[:-1]:x=x[k]
   x[path[-1]]=value
   with self.subTest(path=path),self.assertRaises(d.ReportError):model(r)
 def test_receipt_and_capture_contradictions(self):
  for edit in [lambda r:r['evidence'].update(observed_route_count=2),lambda r:r['evidence'].update(current_completion=False),lambda r:r['evidence'].update(session_closed=True),lambda r:r['evidence'].update(late=True),lambda r:r['evidence'].update(truncated=True),lambda r:r['evidence'].update(observed_route={**r['evidence']['observed_route'],'bytes':21}),lambda r:r['evidence'].update(capture_alias=alias('capture','f')),lambda r:r['capture'].update(stdout=stream(0)),lambda r:r['capture'].update(process_state='timeout'),lambda r:r['capture'].update(stdout=stream(99,99,True))]:
   r=fixture();edit(r)
   with self.assertRaises(d.ReportError):model(r)
  r=fixture('missing');r['status']='OBSERVED_SYNTHETIC'
  with self.assertRaises(d.ReportError):model(r)
  r=fixture('two-routes');r['evidence']['all_predicted_routes_observed_fixture']=True
  with self.assertRaises(d.ReportError):model(r)
 def test_route_unicode_count_and_provenance_contradiction(self):
  r=fixture();r['protocol']['routes'][0].update(bytes=2,chars=1,utf16_units=2)
  with self.assertRaises(d.ReportError):model(r)
  r=fixture('unbound');r['capture']['stdout']=stream(0)
  with self.assertRaises(d.ReportError):model(r)
  r=fixture();r['evidence']['predicted_routes'][0]['bytes']=23;r['evidence']['observed_route']['bytes']=23
  with self.assertRaises(d.ReportError):model(r)
 def test_current_completion_even_when_receipt_holds(self):
  r=fixture('stale');r['capture'].update(mode='async',process_state='pending',exit_code=None,output_shape='unavailable',duration_ms=None,stdout=stream(0));r['protocol'].update(status='unknown',reason='async_not_modeled',routes=[]);r['evidence'].update(policy_status='unknown',policy_reason='async_not_modeled',predicted_route_count=0,predicted_routes=[])
  with self.assertRaises(d.ReportError):model(r)
  r=fixture('stale');r['capture'].update(status='unsupported',profile='unknown',output_shape=None);r['evidence']['capture_status']='unsupported';r['protocol'].update(status='unknown',reason='capture_unsupported',routes=[]);r['evidence'].update(policy_status='unknown',policy_reason='capture_unsupported',predicted_route_count=0,predicted_routes=[])
  with self.assertRaises(d.ReportError):model(r)
  self.assertEqual(model(fixture('stale'))['status'],'HOLD')
 def test_affirmative_no_route_requires_modeled_complete_profile(self):
  for edit in [dict(event='Stop'),dict(profile='unknown'),dict(mode='async'),dict(platform='unknown'),dict(output_shape='structured'),dict(stderr=stream(0)),dict(exit_code=2)]:
   with self.subTest(edit=edit):
    r=fixture('not-routed');r['capture'].update(edit)
    # Last stderr edit also updates emission, so the direct reason is the
    # contradiction rather than the independent lifecycle count.
    if 'stderr' in edit:r['evidence']['emitted']=False
    with self.assertRaises(d.ReportError):model(r)
  self.assertEqual(model(fixture('not-routed'))['status'],'NOT_ROUTED')
 def test_consolidated_lifecycle_and_shape_invariants(self):
  r=fixture('pending');r['evidence'].update(registered=False,started=False,deferred=False)
  with self.assertRaisesRegex(d.ReportError,'unregistered_pending'):model(r)
  r=fixture('pending');r['evidence'].update(started=False,pending=False)
  with self.assertRaisesRegex(d.ReportError,'unbound_deferred'):model(r)
  # The underlying ledger can record registered-before-child pending;
  # do not confuse that legitimate case with unregistered pending.
  r=fixture('pending');r['evidence'].update(started=False,deferred=False)
  self.assertEqual(model(r)['status'],'PENDING')
  r=fixture('stale');r['reason']='session_closed';r['evidence'].update(reason='session_closed',receipt_status='late')
  with self.assertRaisesRegex(d.ReportError,'lifecycle_reason_contradiction'):model(r)
  r=fixture('unbound');r['evidence'].update(ran=True,emitted=True)
  with self.assertRaisesRegex(d.ReportError,'unbound_run_or_emission'):model(r)
  r=fixture('not-routed');r['capture'].update(output_shape='structured',stdout=stream(0),stderr=stream(0));r['evidence'].update(emitted=False,policy_reason='no_modeled_signal');r['protocol']['reason']='no_modeled_signal'
  with self.assertRaisesRegex(d.ReportError,'nonempty_stdout_shape_required'):model(r)
  r=fixture('stale');r['evidence'].update(policy_status='unknown',policy_reason='capture_unknown',predicted_routes=[],predicted_route_count=0)
  with self.assertRaisesRegex(d.ReportError,'current_prediction_contradiction'):model(r)
 def test_cli_fresh_output_and_duplicate_json(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp);a=p/'report.json';b=p/'report.html';a.write_text(json.dumps(fixture()))
   cmd=['python3','-m','hook_signal_gate.dashboard','--report',str(a),'--output',str(b)]
   res=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True);self.assertEqual(res.returncode,0,res.stderr);self.assertTrue(b.exists());old=b.read_bytes();self.assertEqual(subprocess.run(cmd,cwd=ROOT,capture_output=True).returncode,2);self.assertEqual(b.read_bytes(),old)
   a.write_text('{"schema":"x","schema":"y"}');self.assertEqual(subprocess.run(cmd[:-1]+[str(p/'bad.html')],cwd=ROOT,capture_output=True).returncode,2);self.assertFalse((p/'bad.html').exists())
 @unittest.skipUnless(shutil.which('node'),'Node unavailable for deterministic DOM fixture tests')
 def test_actual_js_dom(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp)/'model.json'
   for v in VARIANTS:
    with self.subTest(v=v):
     p.write_text(json.dumps(model(fixture(v))));res=subprocess.run(['node',str(ROOT/'tests/signal_dom_harness.js'),str(p),str(d.STATIC/'signal.js')],capture_output=True,text=True);self.assertEqual(res.returncode,0,res.stderr);self.assertIn('DOM_FIXTURE_OK',res.stdout)
 def test_real_composed_fixtures_when_integrated(self):
  try:
   from hook_signal_gate.coordinator import diagnose
   from hook_signal_gate.fixtures import SCENARIOS
   from hook_signal_gate.selection import fixture_bundle
  except ImportError:self.skipTest('Core modules not present in standalone UI candidate')
  states=set()
  for v in SCENARIOS:
   with self.subTest(v=v):
    r=diagnose(*fixture_bundle(v),alias_key=b'c'*32);m=model(r);states.add(m['status']);self.assertEqual(m['status'],r['status']);self.assertTrue(rendered(r).startswith('<!doctype html>'))
  self.assertEqual(states,set(d.OVERALL))

if __name__=='__main__':unittest.main()
