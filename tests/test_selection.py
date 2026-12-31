import copy
import json
from pathlib import Path
import tempfile
import unittest
from hook_signal_gate.fixtures import SCENARIOS,sha,canonical_json,SIGNAL,context_output,capture_for
from hook_signal_gate.selection import (fixture_bundle,check_bundle,load_bundle,export_fixture,strict_json,lifecycle_sha,
                                         read_regular,SelectionError,MAX_SELECTION_BYTES)

class SelectedFixtureTest(unittest.TestCase):
    def test_every_original_fixture_bytes_pinned_and_deterministic(self):
        self.assertGreaterEqual(len(SCENARIOS),25)
        for s in SCENARIOS:
            with self.subTest(s=s):
                d,c,r=fixture_bundle(s)
                self.assertEqual((d,c,r),fixture_bundle(s))
                self.assertEqual(d["capture_sha256"],sha(c))
                self.assertEqual(d["lifecycle_sha256"],lifecycle_sha(d))
                self.assertEqual(d["host_receipt_sha256"],None if r is None else sha(r))
                self.assertIs(d["simulated"],True)
    def test_independent_receipt_distinct_from_prediction(self):
        p,c,no=fixture_bundle("modeled-context")
        d,c2,r=fixture_bundle("observed-synthetic")
        self.assertEqual(c,c2);self.assertIsNone(no);self.assertIsNotNone(r)
        receipt=json.loads(r)
        self.assertEqual(receipt["signal_sha256"],sha(SIGNAL))
        self.assertEqual(receipt["capture_sha256"],sha(c))
        self.assertEqual(receipt["lifecycle_sha256"],d["lifecycle_sha256"])
        self.assertEqual(receipt["witness_seq"],d["events"][-1]["sequence"])
        self.assertEqual(receipt["observed_ms"],d["events"][-1]["observed_at_ms"])
        self.assertIs(receipt["simulated"],True)
    def test_exact_file_selection_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"new"
            m=export_fixture("observed-synthetic",p)
            args=(p/"selection.json",m["files"]["selection.json"]["sha256"],p/"capture.json",p/"host-receipt.json")
            decl,c,r=load_bundle(*args)
            self.assertEqual((decl,c,r),fixture_bundle("observed-synthetic"))
            for filename in ("selection.json","capture.json","host-receipt.json"):
                f=p/filename;content=f.read_bytes();f.write_bytes(content+b" ")
                with self.assertRaises(SelectionError):load_bundle(*args)
                f.write_bytes(content)
            with self.assertRaises(SelectionError):export_fixture("observed-synthetic",p)
            with self.assertRaises(SelectionError):load_bundle(*args[:3])
    def test_lifecycle_pins_scope_order_and_exact_types(self):
        d,c,r=fixture_bundle("observed-synthetic")
        for mutate in (lambda x:x["events"][0]["binding"].update(event_id="foreign"),
                       lambda x:x["events"][0].update(sequence=True),
                       lambda x:x["events"].pop(),
                       lambda x:x.update(now_ms=1200.0),
                       lambda x:x.update(max_receipt_age_ms=0)):
            a=copy.deepcopy(d);mutate(a)
            with self.assertRaises(SelectionError):check_bundle(a,c,r)
    def test_strict_declaration_and_regular_bounded_input(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1e999}',b'{"x":1.0}',b'{"x":999999999999999999999}',b'x'*(MAX_SELECTION_BYTES+1)):
            with self.assertRaises(SelectionError):strict_json(raw)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f=root/"small";f.write_bytes(b"abcdef")
            self.assertEqual(read_regular(f,6),b"abcdef")
            with self.assertRaises(SelectionError):read_regular(f,5)
            l=root/"link";l.symlink_to(f)
            with self.assertRaises(SelectionError):read_regular(l,6)
            with self.assertRaises(SelectionError):read_regular(root,6)

if __name__=="__main__":unittest.main()
