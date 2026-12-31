"""Actual parser-derived original inert synthetic captures, no execution."""
from dataclasses import asdict,replace
from hashlib import sha256
import base64,json,unittest

from hook_signal_gate import capture as c
from hook_signal_gate.lifecycle import (Scope,Limits,Event,Entry,State,create,record,inspect,
    lifecycle_fingerprint,LifecycleError,DEFAULT_MAX_AGE_MS)


def stream(raw=b'',truncated=False,total=None):
    return {'data_b64':base64.b64encode(raw).decode('ascii'),'observed_bytes':len(raw),
            'total_bytes':(total if truncated else len(raw)),'truncated':truncated}


def raw_capture(*,mode='sync',state='completed',start=100,end=110,timeout=1000,exit_code=0,
                stdout=b'fixture output',stderr=b'',truncated=False,binding=None):
    b={'provider':c.PROVIDER,'harness_version':c.HARNESS_VERSION,'protocol_profile':c.PROTOCOL_PROFILE,
       'platform':'linux','config_sha256':'a'*64,'artifact_sha256':'b'*64,'input_sha256':'c'*64,
       'session_id':'session-1','lifecycle_id':'lifecycle-1','event_id':'event-1','hook_id':'hook-1',
       'invocation_id':'invocation-1','event':'PostToolUse','mode':mode,'on_failure':'default','seq':4}
    if binding:b.update(binding)
    d={'schema':c.SCHEMA,'simulated':True,'binding':b,'timing':{'started_ms':start,'ended_ms':end,'timeout_ms':timeout},
       'process':{'state':state,'exit_code':exit_code},'stdout':stream(stdout,truncated), 'stderr':stream(stderr)}
    return json.dumps(d,sort_keys=True,separators=(',',':')).encode()


def parsed(**kw):
    raw=raw_capture(**kw);res=c.parse_capture(raw)
    assert res.status in ('valid','unsupported'),(res.status,res.reason)
    assert res.capture_sha256==sha256(raw).hexdigest()
    return res


def evt(state,kind,at,capture=None,seq=None,scope=None):
    return Event(state.scope if scope is None else scope,len(state.history)+1 if seq is None else seq,at,kind,
                 None if capture is None else capture.capture_sha256)


def append(state,kind,at,capture=None):
    r=record(state,evt(state,kind,at,capture),capture=capture)
    assert r.accepted,(kind,r.reason)
    return r.state


def started(capture,*,limits=Limits(),age=DEFAULT_MAX_AGE_MS):
    s=create(Scope(capture.binding),90,max_age_ms=age,limits=limits)
    s=append(s,'registered',91);return append(s,'started',100)


class LifecycleTests(unittest.TestCase):
    def test_not_registration_or_start_from_capture_alone(self):
        p=parsed();s=create(Scope(p.binding),90)
        q=inspect(s,90);self.assertEqual((q.status,q.registered,q.started,q.ran,q.emitted),('unknown',False,False,False,False))
        denied=record(s,evt(s,'completed',110,p),capture=p);self.assertFalse(denied.accepted)
        self.assertFalse(inspect(denied.state,110).current_completion)
        s=append(s,'registered',91);self.assertEqual(inspect(s,92).status,'registered')
        s=append(s,'started',100);q=inspect(s,101)
        self.assertEqual((q.status,q.started,q.ran,q.current_completion),('started',True,False,False))

    def test_registration_only_pending_capture_not_started(self):
        p=parsed(state='pending',start=None,end=None,exit_code=None,stdout=b'',stderr=b'')
        s=create(Scope(p.binding),90);s=append(s,'registered',91);s=append(s,'pending',92,p)
        q=inspect(s,93)
        self.assertEqual((q.status,q.pending,q.registered,q.started,q.ran,q.current_completion),('registered',True,True,False,False,False))
        self.assertEqual(q.latest_capture_sha256,p.capture_sha256)
        finish=parsed();s=append(q.state,'started',100);s=append(s,'completed',111,finish)
        self.assertTrue(inspect(s,112).current_completion)

    def test_complete_sync_stdout_and_stderr_only_no_host_proof(self):
        for out,err,expected in ((b'invented stdout',b'','emitted'),(b'',b'invented stderr warning','emitted'),(b'',b'','ran')):
            p=parsed(stdout=out,stderr=err);s=append(started(p),'completed',111,p);q=inspect(s,112)
            self.assertEqual((q.status,q.ran,q.emitted,q.current_completion),(expected,True,bool(out or err),True))
            self.assertEqual(q.reason,'output_bytes_captured' if out or err else 'completed_capture_no_output')
            self.assertEqual((q.completion_sequence,q.completion_observed_ms,q.latest_capture_sha256),(3,111,p.capture_sha256))
            self.assertFalse(q.host_delivery_observed or q.model_comprehension_verified or q.authorized or q.live_ready)
            self.assertTrue(q.simulated)

    def test_async_pending_deferred_and_complete(self):
        p=parsed(mode='async',state='pending',end=None,exit_code=None,stdout=b'');f=parsed(mode='async',end=140)
        s=started(p); s=append(s,'pending',105,p)
        q=inspect(s,106);self.assertEqual((q.status,q.pending,q.ran),('pending',True,False))
        s=append(q.state,'deferred',107);q=inspect(s,108)
        self.assertEqual((q.status,q.deferred,q.current_completion),('deferred',True,False))
        s=append(q.state,'completed',141,f);q=inspect(s,142)
        self.assertEqual((q.status,q.pending,q.deferred,q.ran,q.current_completion),('emitted',False,False,True,True))
        self.assertEqual(q.total_capture_bytes,p.byte_length+f.byte_length)

    def test_async_late_after_close_cannot_promote(self):
        p=parsed(mode='async',end=150);s=started(p);s=append(s,'pending',105);s=append(s,'session_closed',120)
        s=append(s,'completed',151,p);q=inspect(s,152)
        self.assertEqual((q.status,q.late,q.session_closed,q.ran,q.emitted,q.current_completion),('late',True,True,True,True,False))
        self.assertEqual((q.closed_sequence,q.closed_observed_ms),(4,120));self.assertIsNone(q.completion_sequence)
        denied=record(q.state,evt(q.state,'host_observation_slot',153));self.assertEqual(denied.reason,'host_slot_unavailable')
        self.assertFalse(inspect(denied.state,154).host_delivery_observed)

    def test_host_slot_is_chronology_only_and_closure_preserves_historical_identity(self):
        p=parsed();s=append(started(p),'completed',110,p)
        s=append(s,'host_observation_slot',111);q=inspect(s,112)
        self.assertEqual((q.host_slot_sequence,q.host_slot_observed_ms,q.completion_sequence),(4,111,3))
        self.assertTrue(q.current_completion);self.assertFalse(q.host_delivery_observed)
        s=append(q.state,'session_closed',113);q=inspect(s,114)
        self.assertEqual((q.status,q.completion_sequence,q.host_slot_sequence,q.closed_sequence),('session_closed',3,4,5))
        self.assertFalse(q.current_completion or q.host_delivery_observed)
        no_output=parsed(stdout=b'',stderr=b'');z=append(started(no_output),'completed',111,no_output)
        self.assertEqual(record(z,evt(z,'host_observation_slot',112)).reason,'host_slot_unavailable')

    def test_timeout_cancel_and_launch_error_are_not_completion(self):
        for kind,end,expected in (('timeout',1100,'timeout'),('cancelled',105,'cancelled')):
            p=parsed(state=kind,end=end,exit_code=None,stdout=b'');s=append(started(p),kind,end,p);q=inspect(s,end)
            self.assertEqual((q.status,q.ran,q.current_completion),(expected,False,False))
            late=parsed(end=110);observed=max(end,110)+1;s=append(s,'completed',observed,late);q=inspect(s,observed+1)
            self.assertTrue(q.late);self.assertFalse(q.ran or q.current_completion)
        p=parsed(state='launch_error',start=None,end=92,exit_code=None,stdout=b'')
        s=create(Scope(p.binding),90);s=append(s,'registered',91);s=append(s,'launch_error',92,p)
        q=inspect(s,93);self.assertEqual((q.status,q.started,q.ran,q.current_completion),('launch_error',False,False,False))

    def test_unsupported_and_truncated_capture_do_not_complete_current(self):
        p=parsed(truncated=True);q=inspect(append(started(p),'completed',111,p),112)
        self.assertEqual((q.status,q.truncated,q.ran,q.emitted,q.current_completion),('truncated',True,True,True,False))
        p=parsed(binding={'harness_version':'unknown-version'});q=inspect(append(started(p),'completed',111,p),112)
        self.assertEqual((q.status,q.capture_status,q.ran,q.current_completion),('unknown','unsupported',True,False))
        # Forged valid status on unsupported profile is not accepted.
        bad=replace(p,status='valid',output=c.Output('plain_text'))
        self.assertEqual(record(started(p),evt(started(p),'completed',111,bad),capture=bad).reason,'capture_metadata_invalid')

    def test_full_binding_foreign_sequence_time_and_wrong_capture(self):
        p=parsed();s=started(p)
        for field,value in (('session_id','foreign-session'),('lifecycle_id','other-life'),('event_id','other-event'),
                            ('hook_id','other-hook'),('invocation_id','other-invoke'),('event','SessionStart'),('seq',5),('config_sha256','d'*64)):
            b=replace(p.binding,**{field:value});foreign=Scope(b)
            r=record(s,evt(s,'completed',111,p,scope=foreign),capture=p)
            self.assertEqual((r.accepted,r.reason,r.state),(False,'foreign_scope',s))
        for field,value in (('session_id','other'),('seq',5),('event','SessionStart')):
            q=replace(p,binding=replace(p.binding,**{field:value}))
            r=record(s,evt(s,'completed',111,p),capture=q);self.assertFalse(r.accepted);self.assertFalse(inspect(r.state,112).current_completion)
        wrong=replace(evt(s,'completed',111,p),capture_sha256='0'*64)
        self.assertEqual(record(s,wrong,capture=p).reason,'capture_identity_mismatch')
        self.assertEqual(record(s,evt(s,'completed',109,p),capture=p).reason,'capture_timing_mismatch')
        later_start=parsed(start=101,end=110)
        self.assertEqual(record(s,evt(s,'completed',111,later_start),capture=later_start).reason,'capture_timing_mismatch')

    def test_duplicate_conflict_gap_clock_and_replayed_capture(self):
        p=parsed();s=started(p);e=evt(s,'completed',111,p);s=record(s,e,capture=p).state
        q=inspect(s,112);dup=record(q.state,e,capture=p)
        self.assertEqual((dup.accepted,dup.reason,dup.state),(False,'duplicate',q.state))
        conflict=record(q.state,replace(e,observed_at_ms=112),capture=p)
        self.assertEqual(conflict.reason,'sequence_conflict');self.assertFalse(inspect(conflict.state,113).current_completion)
        s=started(p);gap=record(s,evt(s,'completed',111,p,seq=4),capture=p)
        self.assertEqual(gap.reason,'sequence_gap')
        q=inspect(s,120);self.assertEqual(record(q.state,evt(q.state,'completed',111,p),capture=p).reason,'clock_rollback')
        self.assertEqual(inspect(q.state,119).reason,'clock_rollback')
        p=parsed(mode='async',state='pending',end=None,exit_code=None,stdout=b'')
        s=append(started(p),'pending',105,p)
        self.assertEqual(record(s,evt(s,'pending',106,p),capture=p).reason,'capture_replay')

    def test_inspection_actual_clock_rollback_latches_hold_and_invalid_type_no_view(self):
        p=parsed();s=append(started(p,age=100),'completed',111,p)
        live=inspect(s,120);self.assertTrue(live.current_completion)
        rb=inspect(live.state,119);self.assertEqual((rb.status,rb.reason,rb.state.fault),('unknown','clock_rollback','clock_rollback'))
        after=inspect(rb.state,120);self.assertFalse(after.current_completion)
        self.assertEqual((after.status,after.reason),('unknown','clock_rollback'))
        denied=record(after.state,evt(after.state,'host_observation_slot',121))
        self.assertEqual((denied.accepted,denied.reason),(False,'lifecycle_held'))
        # A prior independent contradiction is not overwritten; malformed
        # clock values are not a valid integer observation or chronology proof.
        held=replace(live.state,fault='sequence_gap')
        self.assertEqual(inspect(held,119).state.fault,'sequence_gap')
        malformed=inspect(live.state,True)
        self.assertEqual((malformed.status,malformed.reason,malformed.current_completion,malformed.state),('unknown','invalid_clock',False,live.state))

    def test_stale_completion_not_refreshed_by_slot_or_duplicate(self):
        p=parsed();s=append(started(p,age=10),'completed',110,p);s=append(s,'host_observation_slot',115)
        q=inspect(s,121);self.assertEqual((q.status,q.current_completion),('stale',False))
        s=append(started(p,age=10),'completed',110,p)
        r=record(s,evt(s,'host_observation_slot',121));self.assertEqual(r.reason,'host_slot_unavailable')
        q=inspect(s,121);d=record(q.state,s.history[-1].event,capture=p)
        self.assertEqual(d.reason,'duplicate');self.assertEqual(inspect(d.state,121).status,'stale')
        # New isolated timeline does not know history from old attempt.
        self.assertEqual(inspect(create(s.scope,121),121).status,'unknown')

    def test_late_observation_cannot_refresh_old_process_end_or_predate_registration(self):
        p=parsed();s=append(started(p,age=10),'completed',121,p);q=inspect(s,122)
        self.assertEqual((q.status,q.completion_ended_ms,q.completion_observed_ms,q.current_completion),('stale',110,121,False))
        self.assertEqual(record(q.state,evt(q.state,'host_observation_slot',123)).reason,'host_slot_unavailable')
        p=parsed(state='launch_error',start=None,end=89,exit_code=None,stdout=b'')
        s=append(create(Scope(p.binding),90),'registered',91)
        r=record(s,evt(s,'launch_error',92,p),capture=p)
        self.assertEqual(r.reason,'capture_timing_mismatch')

    def test_tight_caps_invalid_types_and_no_fabricated_timeout(self):
        p=parsed();s=started(p,limits=Limits(max_events=2));r=record(s,evt(s,'completed',111,p),capture=p)
        self.assertEqual(r.reason,'event_budget');self.assertFalse(inspect(r.state,112).current_completion)
        s=started(p,limits=Limits(max_capture_bytes=p.byte_length-1));r=record(s,evt(s,'completed',111,p),capture=p)
        self.assertEqual(r.reason,'capture_byte_budget')
        s=started(p,limits=Limits(max_span_ms=20));q=inspect(s,111)
        self.assertEqual((q.status,q.reason,q.ran),('unknown','time_budget_elapsed',False))
        r=record(s,evt(s,'completed',111,p),capture=p);self.assertEqual(r.reason,'time_budget')
        with self.assertRaises(LifecycleError):create(s.scope,90,limits=Limits(max_events=True))
        with self.assertRaises(LifecycleError):create(Scope(replace(p.binding,seq=True)),90)
        s=started(p);r=record(s,replace(evt(s,'completed',111,p),observed_at_ms=True),capture=p)
        self.assertEqual(r.reason,'invalid_event');self.assertFalse(inspect(r.state,112).current_completion)
        self.assertFalse(inspect(replace(s,history=(Entry(evt(s,'completed',111,p,seq=1),p),)),112).current_completion)

    def test_fingerprint_binds_all_exact_scope_time_budget_and_inventory(self):
        p=parsed();s=started(p);events=tuple(e.event for e in s.history)+(evt(s,'completed',111,p),)
        h=lifecycle_fingerprint(s.scope,s.created_ms,events)
        body={'schema':'hook-signal.lifecycle-inventory.v1','binding':asdict(s.scope.binding),'created_ms':s.created_ms,
              'max_age_ms':DEFAULT_MAX_AGE_MS,'limits':asdict(Limits()),'events':[{'sequence':e.sequence,
                'observed_at_ms':e.observed_at_ms,'kind':e.kind,'capture_sha256':e.capture_sha256} for e in events]}
        self.assertEqual(h,sha256(json.dumps(body,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest())
        self.assertNotEqual(h,lifecycle_fingerprint(s.scope,s.created_ms,events,max_age_ms=100))
        self.assertNotEqual(h,lifecycle_fingerprint(s.scope,s.created_ms,events,limits=Limits(max_span_ms=100)))
        self.assertNotEqual(h,lifecycle_fingerprint(s.scope,s.created_ms,(*events[:-1],replace(events[-1],observed_at_ms=112))))
        self.assertNotEqual(h,lifecycle_fingerprint(s.scope,s.created_ms,(*events[:-1],replace(events[-1],capture_sha256='0'*64))))
        self.assertNotEqual(h,lifecycle_fingerprint(s.scope,s.created_ms,(*events[:-1],replace(events[-1],sequence=4))))

    def test_bounded_128_event_stress_and_no_extra_admission(self):
        p=parsed(mode='async',end=1000);s=started(p,limits=Limits(max_events=128))
        for i in range(126):s=append(s,'pending',101+i)
        q=inspect(s,227);self.assertEqual((q.accepted_events,q.status,q.ran),(128,'pending',False))
        self.assertFalse(record(q.state,evt(q.state,'completed',1000,p),capture=p).accepted)

if __name__=='__main__':unittest.main()
