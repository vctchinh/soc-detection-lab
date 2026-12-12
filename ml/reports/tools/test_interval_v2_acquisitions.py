"""Regressions for read-only V1 evidence joins against actual saved Manager alerts."""

from pathlib import Path
import unittest

import evaluate_interval_v2_acquisitions as exp


class AcquisitionEvidenceTest(unittest.TestCase):
    def records(self, acquisition):
        path=exp.ROOT/"acquisitions"/acquisition/"alerts.jsonl"
        if not path.is_file():
            self.skipTest("archived acquisition unavailable")
        with path.open("rb") as stream:
            return [exp.lc.alert(line)[0] for line in stream]

    def test_icmp_zero_port_string_and_number_preserve_wire_identity(self):
        r=next(row for row in self.records(exp.PILOT) if row.get("data",{}).get("proto")=="ICMP")
        d=r["data"]
        numeric=d|{"src_port":0,"dest_port":0,"icmp_type":int(d["icmp_type"]),
                   "icmp_code":int(d["icmp_code"])}
        self.assertEqual(exp.wire_key(d),exp.wire_key(numeric))
        self.assertNotEqual(exp.wire_key(d),exp.wire_key(numeric|{"icmp_type":0}))

    def test_apt_transactions_that_share_projection_identity_stay_distinct(self):
        r=self.records(exp.FIT01)
        same_flow=r[511:520]
        self.assertEqual(len({exp.network_key(x)[0] for x in same_flow}),1)
        self.assertEqual(len({exp.network_key(x) for x in same_flow}),9)

    def test_workload_receipts_match_replayed_source_links(self):
        path=exp.ROOT/"acquisitions"/exp.PILOT
        if not path.is_dir():
            self.skipTest("archived pilot unavailable")
        index,details,provenance=exp.workload_evidence(path,exp.digest(path/"SHA256SUMS"))
        self.assertEqual(len(index),71)
        self.assertEqual(provenance["linked_unique_manager_alerts"],71)
        self.assertTrue(details)
