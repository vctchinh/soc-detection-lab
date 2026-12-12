"""Non-live tests of scope, safeguards and checksummed demo intake."""

from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import collect_interval_demo as demo


class DemoTest(unittest.TestCase):
    def test_plan_has_no_actor_or_network_side_effects(self):
        with patch.object(demo, "ssh", side_effect=AssertionError):
            plain=demo.plan(None,False)
        self.assertEqual(len(plain["steps"]),3)
        with_http=demo.plan(8080,True)
        self.assertEqual(with_http["steps"][3],{"action":"existing_http_health","target":demo.VM,
                                               "port":8080,"method":"HEAD","path":"/"})
        self.assertEqual(with_http["steps"][4]["command"],"sudo -n -- /usr/bin/id -un")

    def test_unfinished_v2_spool_is_blocked(self):
        with TemporaryDirectory() as temp:
            work=Path(temp)
            spool=work/"workloads/v2-test/spool"
            spool.mkdir(parents=True)
            (spool/"spool.sqlite").touch()
            with patch.object(demo.lc,"status",return_value={"finalized_at_utc":None}):
                with self.assertRaisesRegex(ValueError,"unfinished"):
                    demo.idle(work)

    def test_intake_uses_preserved_manager_rows_and_idempotent_receipt(self):
        eid="smoke-test-20261209-143002"
        archive=Path.home()/"SIEM/datasets/local-adaptation/acquisitions"/eid
        if not archive.is_dir():
            self.skipTest("stored Manager checksum fixture unavailable")
        with TemporaryDirectory() as temp:
            root=Path(temp)
            shutil.copytree(archive,root/"acquisitions"/eid)
            frame={"episode_id":eid,"status":"completed","plan":demo.plan(None,False),"timeline":""}
            with patch.object(demo,"DATASET",str(root)),patch.object(demo,"EVE_SOURCE",root/"absent-eve.jsonl"):
                first=demo.seal(demo.lc.json_bytes(frame))
                self.assertEqual(first,demo.seal(demo.lc.json_bytes(frame)))
                self.assertEqual(first["manager_rows"],3)
                self.assertFalse(first["eve_tail_brackets_window"])
                self.assertFalse(first["ground_truth_approved"])
                with self.assertRaisesRegex(ValueError,"differs"):
                    demo.seal(demo.lc.json_bytes(frame|{"status":"interrupted"}))


if __name__=="__main__":
    unittest.main()
