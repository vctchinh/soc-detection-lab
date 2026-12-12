"""Dry tests for the fixture. No sockets, Manager alerts or previously scored rows."""

from io import BytesIO
from pathlib import Path, PureWindowsPath
import shlex
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

import interval_web_fixture as web


class WebFixtureTest(unittest.TestCase):
    def test_windows_local_path_cannot_leak_into_ubuntu_plan_or_upload(self):
        with TemporaryDirectory() as tmp:
            folder=Path(tmp)
            windows_root=PureWindowsPath(web.REMOTE_ROOT)
            self.assertIn("\\",str(windows_root))
            with patch.object(web,"ROOT",windows_root):
                plan=web.fixture_plan()
                self.assertEqual(plan["data_root"],web.REMOTE_ROOT)
                frame={"episode_id":"v1-web-example","plan":plan}
                web.lc.write_doc(folder/"execution.json",frame)
                def push_pending(_,transport):
                    self.assertEqual(shlex.split(transport.command[-1])[-2:],["--root",web.REMOTE_ROOT])
                    return {"published":True}
                with (patch.object(web.lc,"status",return_value={"finalized_at_utc":"present"}),
                      patch.object(web.lc,"push_pending",side_effect=push_pending),
                      patch.object(web,"remote",return_value={"execution_sha256":web.lc.checksum(web.lc.json_bytes(frame))}),
                      patch.object(web.demo,"ssh",return_value=b"{}")):
                    web.push(folder)

    def test_sealed_episode_matches_reverse_http_alerts_and_preserves_unknowns(self):
        episode="v1-web-20261209T123747-41bda411"
        root=web.ROOT/"manifests"/f"{episode}.evidence"
        if not root.is_dir():
            self.skipTest("actual sealed web fixture episode not available")
        frame=web.lc.decode((root/"execution.json").read_bytes())
        proof=web.verify_requests(frame,[web.lc.decode(line) for line in (root/"fixture-http.jsonl").read_bytes().splitlines()])
        matched={}
        for i,line in enumerate((root/"eve-fixture.jsonl").read_bytes().splitlines(),1):
            web.index_eve(matched,i,web.lc.decode(line))
        records=[web.lc.decode(line) for line in (web.ROOT/"acquisitions"/episode/"alerts.jsonl").read_bytes().splitlines()]
        labels=[web.label(row,matched,proof) for row in records]
        self.assertEqual([r[0] for r in labels].count("verified_in_taxonomy"),5)
        self.assertEqual([r[0] for r in labels].count("benign"),1)
        self.assertEqual([r[0] for r in labels].count("ambiguous"),7)
        missing_http={key:refs for key,refs in matched.items() if key[0]=="alert"}
        self.assertTrue(all(web.label(row,missing_http,proof)[0]=="ambiguous" for row in records))

    def test_plan_is_fixed_read_only_and_does_not_contact_network(self):
        with patch.object(web.demo,"ssh",side_effect=AssertionError):
            plan=web.fixture_plan()
        self.assertEqual([r["path"] for r in plan["steps"]],list(web.ROUTES))
        self.assertEqual({r["method"] for r in plan["steps"]},{"GET"})
        self.assertEqual(plan["port"],18080)

    def test_only_approved_client_ip_can_reach_handler(self):
        self.assertTrue(web.FixtureHTTP.verify_request(None,None,(web.demo.CLIENT,49152)))
        self.assertFalse(web.FixtureHTTP.verify_request(None,None,("192.168.92.2",49152)))

    def test_handler_records_real_response_data_in_memory_without_network(self):
        with TemporaryDirectory() as tmp:
            log=Path(tmp)/"fixture.jsonl"
            tag="1"*32
            handler=object.__new__(web.Handler)
            handler.path="/fixture/retired"
            handler.headers={"X-Lab-Request":tag}
            access_log=Path(tmp)/"access.log"
            handler.server=SimpleNamespace(tokens=set(),log_path=log)
            handler.client_address=(web.demo.CLIENT,55000)
            handler.request_version="HTTP/1.1"
            handler.wfile=BytesIO()
            sent=[]
            handler.send_response=sent.append
            handler.send_header=lambda *unused:None
            handler.end_headers=lambda :None
            handler.do_GET()
            self.assertEqual(sent,[404])
            row=web.lc.decode(log.read_bytes())
            self.assertEqual(row["path"],"/fixture/retired")
            self.assertEqual(row["token"],tag)
            self.assertEqual(row["response_sha256"],web.lc.checksum(handler.wfile.getvalue()))
            self.assertFalse(access_log.exists())
            if web.os.name!="posix":
                return
            handler.server.apache_access_path=access_log
            handler.headers={"X-Lab-Request":"2"*32}
            handler.wfile=BytesIO()
            with patch.object(web.lc,"now",return_value="2026-12-09T12:38:01.123Z"):
                handler.do_GET()
            expected=(f'{web.demo.CLIENT} - - [09/Dec/2026:12:38:01 +0000] '
                      f'"GET /fixture/retired HTTP/1.1" 404 {len(handler.wfile.getvalue())} "-" "-"\n')
            self.assertEqual(access_log.read_text(),expected)

    def test_access_log_setup_matches_wazuh_fragment_and_preserves_existing_data(self):
        fragment=Path(web.__file__).resolve().parents[3]/"wazuh/experiments/v1-web-fixture-localfile.xml"
        settings=ElementTree.parse(fragment).getroot()
        self.assertEqual(settings.tag,"localfile")
        self.assertEqual(settings.findtext("location"),web.apache_access_path().as_posix())
        self.assertEqual(settings.findtext("log_format"),"apache")
        self.assertEqual(settings.findtext("only-future-events"),"yes")
        if web.os.name!="posix":
            return
        with TemporaryDirectory() as tmp, patch.object(web,"ROOT",Path(tmp)):
            log=web.prepare_access_log()
            self.assertEqual(log.read_bytes(),b"")
            log.write_bytes(b"existing\n")
            self.assertEqual(web.prepare_access_log().read_bytes(),b"existing\n")
            self.assertEqual(log.stat().st_mode & 0o777,0o600)

    def test_apache_access_log_opt_in_reaches_remote_runner(self):
        with patch.object(web.demo,"ssh",return_value=b"{}") as ssh:
            web.remote("start","v1-web-example",authorization=True,apache_access_log=True)
            self.assertIn("--apache-access-log",shlex.split(ssh.call_args.args[0]))
            web.remote("start","v1-web-example",authorization=True)
            self.assertNotIn("--apache-access-log",shlex.split(ssh.call_args.args[0]))

    def test_execution_requires_both_operator_confirmations(self):
        for action in ("run","start","serve","stop","finish"):
            with patch("sys.argv",["fixture",action,"--episode","v1-web-example","--confirm-lab-scope"]):
                with patch.object(web,"collect",side_effect=AssertionError),patch.object(web,"start",side_effect=AssertionError):
                    with self.assertRaises(SystemExit):
                        web.main()

    def test_correspondence_requires_echo_tuple_path_and_response_checksum(self):
        eid="v1-web-example"
        cfg=web.fixture_plan()
        now=web.lc.now()
        stage=cfg["steps"][0]
        tag="a"*32
        response={"utc":now,"token":tag,"client_port":51000,"client_ip":web.demo.CLIENT,
                  "server_ip":web.demo.VM,"server_port":web.PORT,"path":stage["path"],"method":"GET",
                  "response_sha256":"fixturehash","status":200}
        request={"episode_id":eid,"step":stage,"token":tag,"start_utc":now,"end_utc":now,
                 "echo_matches":True,"client_port":51000,"response_sha256":"fixturehash","status":200}
        frame={"episode_id":eid,"timeline":web.lc.json_bytes(request).decode()+"\n"}
        self.assertEqual(len(web.verify_requests(frame,[response])),1)
        self.assertEqual(web.verify_requests(frame,[response|{"client_port":51001}]),{})
        self.assertEqual(web.verify_requests(frame,[response|{"response_sha256":"different"}]),{})
