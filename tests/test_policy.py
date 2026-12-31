"""Pure binding/policy tests; actual selected synthetic captures separate."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from hook_signal_gate.policy import binding_fingerprint,predict_signal,PolicyInputError


def binding():
    return {"provider":"claude_code","harness_version":"2.1.358",
            "protocol_profile":"claude-code-hooks-docs-2026-12-31-subset-v1","platform":"linux",
            "config_sha256":"a"*64,"artifact_sha256":"b"*64,"input_sha256":"c"*64,
            "lifecycle_id":"lifecycle","session_id":"session","event_id":"event","hook_id":"hook",
            "invocation_id":"invocation","event":"PostToolUse","mode":"sync","on_failure":"default","seq":1}


class InputTests(unittest.TestCase):
    def test_exact_canonical_binding_and_foreign_fields(self):
        base=binding();reverse=dict(reversed(list(base.items())))
        self.assertEqual(binding_fingerprint(base),binding_fingerprint(reverse))
        for k in ("config_sha256","artifact_sha256","input_sha256"):
            b=deepcopy(base);b[k]="e"*64
            self.assertNotEqual(binding_fingerprint(base),binding_fingerprint(b))
        for k in ("session_id","event_id","lifecycle_id","hook_id","invocation_id","event","harness_version","protocol_profile","platform","on_failure"):
            b=deepcopy(base);b[k]="different"
            self.assertNotEqual(binding_fingerprint(base),binding_fingerprint(b))

    def test_reject_shape_wildcard_null_wrong_type_and_bad_pins(self):
        for k,v in (("seq",True),("seq",0),("seq",1.0),("event_id","*"),("session_id",None),
                    ("artifact_sha256","A"*64),("hook_id","/private/path"),("invocation_id","x"*97)):
            bad=binding();bad[k]=v
            with self.subTest(k=k,v=type(v)):
                with self.assertRaisesRegex(PolicyInputError,"invalid_expected_binding"):binding_fingerprint(bad)
                r=predict_signal(b"fixture",expected_binding=bad,expected_capture_sha256="a"*64)
                self.assertEqual(r.status,"unknown");self.assertEqual(r.reason,"invalid_expected_binding")
                self.assertFalse(r.routes)
        for bad in ({},None,[]):
            self.assertEqual(predict_signal(b"fixture",expected_binding=bad,expected_capture_sha256="a"*64).reason,"invalid_expected_binding")
        for digest in (None,False,"*","A"*64,"a"*63):
            self.assertEqual(predict_signal(b"fixture",expected_binding=binding(),expected_capture_sha256=digest).reason,"invalid_expected_capture_sha256")

    def test_unavailable_capture_dependency_never_predicts(self):
        with patch("hook_signal_gate.policy._deps",side_effect=ImportError("private SDK path")):
            r=predict_signal(b"fixture",expected_binding=binding(),expected_capture_sha256="a"*64)
        self.assertEqual(r.reason,"capture_parser_unavailable")
        self.assertFalse(r.routes)
        self.assertEqual(r.actual_delivery,"unknown");self.assertEqual(r.model_comprehension,"unknown")
        for k in ("source_authenticated","action_authorized","enforcement_verified","registration_observed","execution_observed"):
            self.assertIs(getattr(r,k),False)

if __name__=="__main__":unittest.main()
