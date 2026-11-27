"""Comprehensive unit & integration tests for Fiddler .saz parsing, correlation, and JMX generation/enhancement."""

import gzip
import json
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from saz import (
    build_jmx_from_saz,
    detect_correlations,
    enhance_jmx_from_saz,
    group_sessions_into_transactions,
    inspect_jmx_plan,
    parse_saz,
    summarize_saz,
)


def _chunk_bytes(data: bytes, size: int = 24) -> bytes:
    out = bytearray()
    for i in range(0, len(data), size):
        piece = data[i : i + size]
        out.extend(f"{len(piece):x}\r\n".encode("ascii"))
        out.extend(piece)
        out.extend(b"\r\n")
    out.extend(b"0\r\n\r\n")
    return bytes(out)


def _make_metadata_xml(
    comment: Optional[str] = None,
    begin: str = "2026-11-26T10:00:00.0000000+13:00",
    done: str = "2026-11-26T10:00:00.5000000+13:00",
) -> bytes:
    flags_xml = f'<SessionFlag N="ui-comments" V="{comment}" />' if comment is not None else '<SessionFlag N="ui-comments" V="[*]" />'
    xml_str = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Session SID="1" BitFlags="0">\n'
        f'  <SessionTimers ClientBeginRequest="{begin}" ClientDoneResponse="{done}" />\n'
        f"  <SessionFlags>{flags_xml}</SessionFlags>\n"
        "</Session>\n"
    )
    return xml_str.encode("utf-8")


def build_synthetic_saz(saz_path: Path, entries: List[Tuple[str, bytes, bytes, bytes]]) -> Path:
    """Write a synthetic Fiddler .saz archive from (sid, req_bytes, resp_bytes, meta_bytes) tuples."""
    with zipfile.ZipFile(saz_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("_index.htm", "<html><body>Fiddler Archive</body></html>")
        for sid, req_b, resp_b, meta_b in entries:
            zf.writestr(f"raw/{sid}_c.txt", req_b)
            zf.writestr(f"raw/{sid}_s.txt", resp_b)
            zf.writestr(f"raw/{sid}_m.xml", meta_b)
    return saz_path


def _jmx_child_pairs(hash_tree: ET.Element) -> List[Tuple[ET.Element, ET.Element]]:
    children = list(hash_tree)
    return list(zip(children[::2], children[1::2]))


def _companion_hash_tree(root: ET.Element, element: ET.Element) -> Optional[ET.Element]:
    for parent_hash_tree in root.iter("hashTree"):
        for child, companion in _jmx_child_pairs(parent_hash_tree):
            if child is element:
                return companion
    return None


def _sample_workflow_entries() -> List[Tuple[str, bytes, bytes, bytes]]:
    """Build a realistic multi-step workflow with CONNECT tunnel, static noise, Set-Cookie static, CSRF + Bearer token + JSON ID."""
    csrf_val = "CfDJ8N_csrfTokenValue_987654321"
    bearer_val = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dynamicPayloadToken123"
    order_id = "ord-9f8e7d6c-2026"

    # 001: HTTPS CONNECT tunnel (must be skipped)
    e1 = (
        "001",
        b"CONNECT app.example.org:443 HTTP/1.1\r\nHost: app.example.org:443\r\n\r\n",
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        _make_metadata_xml("UJ01_01_OpenLogin"),
    )

    # 002: Login HTML page (gzipped + chunked response containing hidden __RequestVerificationToken)
    html_body = (
        f'<html><body><form action="/login" method="post">'
        f'<input type="hidden" name="__RequestVerificationToken" value="{csrf_val}" />'
        f"</form></body></html>"
    ).encode("utf-8")
    gz_chunked = _chunk_bytes(gzip.compress(html_body))
    e2 = (
        "002",
        (
            b"GET https://app.example.org/login HTTP/1.1\r\n"
            b"Host: app.example.org\r\n"
            b"User-Agent: Mozilla/5.0 TestBrowser\r\n"
            b"Accept-Language: en-NZ,en;q=0.9\r\n"
            b"Sec-Fetch-Dest: document\r\n\r\n"
        ),
        (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Encoding: gzip\r\n\r\n"
            + gz_chunked
        ),
        _make_metadata_xml(
            "UJ01_01_OpenLogin",
            begin="2026-11-26T10:00:01.0000000+13:00",
            done="2026-11-26T10:00:01.4000000+13:00",
        ),
    )

    # 003: Passive CSS asset inside UJ01_01_OpenLogin (should be skipped)
    e3 = (
        "003",
        b"GET https://app.example.org/static/site.css HTTP/1.1\r\nHost: app.example.org\r\nSec-Fetch-Dest: style\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\nbody { color: #111; }",
        _make_metadata_xml("UJ01_01_OpenLogin"),
    )

    # 004: State-bearing static-looking JS that sets a cookie (MUST be kept!)
    e4 = (
        "004",
        b"GET https://app.example.org/auth/bootstrap.js HTTP/1.1\r\nHost: app.example.org\r\nSec-Fetch-Dest: script\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nSet-Cookie: boot_sess=abc123; Path=/\r\n\r\nwindow.__BOOT=1;",
        _make_metadata_xml(
            "UJ01_01_OpenLogin",
            begin="2026-11-26T10:00:01.5000000+13:00",
            done="2026-11-26T10:00:01.8000000+13:00",
        ),
    )

    # 005: Uncommented background noise between steps (should be skipped in tagged_only)
    e5 = (
        "005",
        b"GET https://app.example.org/ping HTTP/1.1\r\nHost: app.example.org\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        _make_metadata_xml(None),
    )

    # 006: POST /login sending __RequestVerificationToken -> returns JSON with accessToken & orderId (3.2s think time after 004)
    form_body = f"username=tester&password=secret&__RequestVerificationToken={csrf_val}".encode("utf-8")
    login_resp = json.dumps({"accessToken": bearer_val, "data": {"orderId": order_id}}).encode("utf-8")
    e6 = (
        "006",
        (
            b"POST https://app.example.org/login HTTP/1.1\r\n"
            b"Host: app.example.org\r\n"
            b"User-Agent: Mozilla/5.0 TestBrowser\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
            + form_body
        ),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + login_resp,
        _make_metadata_xml(
            "UJ01_02_SubmitLogin",
            begin="2026-11-26T10:00:05.0000000+13:00",
            done="2026-11-26T10:00:05.6000000+13:00",
        ),
    )

    # 007: POST /api/orders/<orderId>?mode=fast with Authorization: Bearer <token> and JSON body + PDF export
    json_req = json.dumps({"orderId": order_id, "query": "AnnualPlan"}).encode("utf-8")
    e7 = (
        "007",
        (
            f"POST https://app.example.org/api/orders/{order_id}?mode=fast HTTP/1.1\r\n"
            f"Host: app.example.org\r\n"
            f"Authorization: Bearer {bearer_val}\r\n"
            f"Content-Type: application/json\r\n\r\n"
        ).encode("utf-8")
        + json_req,
        b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"status":"ok"}',
        _make_metadata_xml(
            "UJ01_03_SearchOrder",
            begin="2026-11-26T10:00:08.0000000+13:00",
            done="2026-11-26T10:00:08.4000000+13:00",
        ),
    )

    # 008: Business PDF download in UJ01_03_SearchOrder (must NOT be skipped as static noise)
    e8 = (
        "008",
        (
            f"GET https://app.example.org/reports/annual-plan.pdf HTTP/1.1\r\n"
            f"Host: app.example.org\r\n"
            f"Authorization: Bearer {bearer_val}\r\n\r\n"
        ).encode("utf-8"),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4...",
        _make_metadata_xml(
            "UJ01_03_SearchOrder",
            begin="2026-11-26T10:00:08.5000000+13:00",
            done="2026-11-26T10:00:09.0000000+13:00",
        ),
    )

    return [e1, e2, e3, e4, e5, e6, e7, e8]


class TestSazParserAndCorrelator(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.saz_path = build_synthetic_saz(Path(self.tmp.name) / "capture.saz", _sample_workflow_entries())

    def test_parse_and_smart_static_filtering(self):
        summary = summarize_saz(self.saz_path, grouping_mode="tagged_only")
        self.assertEqual(summary.total_raw_sessions, 8)
        self.assertEqual(summary.connect_tunnels_skipped, 1)
        self.assertEqual(summary.static_assets_skipped, 1)  # site.css skipped
        self.assertEqual(summary.static_assets_kept, 1)     # bootstrap.js kept due to Set-Cookie
        self.assertEqual(summary.uncommented_skipped, 1)    # /ping skipped
        self.assertEqual(summary.kept_sessions, 5)          # 002, 004, 006, 007, 008

        tx_names = [t.name for t in summary.transactions]
        self.assertEqual(tx_names, ["UJ01_01_OpenLogin", "UJ01_02_SubmitLogin", "UJ01_03_SearchOrder"])
        # Inter-transaction think time between UJ01_01 end (01.8s) and UJ01_02 start (05.0s) = 3200 ms
        self.assertEqual(summary.transactions[1].think_time_before_ms, 3200)
        self.assertEqual(summary.transactions[2].think_time_before_ms, 2400)

    def test_carry_forward_grouping(self):
        sessions, _ = parse_saz(self.saz_path)
        groups, skipped = group_sessions_into_transactions(sessions, grouping_mode="carry_forward")
        self.assertEqual(skipped, 0)
        # Session 005 (/ping) carries forward into UJ01_01_OpenLogin
        self.assertEqual(len(groups[0].sessions), 3)

    def test_detect_correlations(self):
        sessions, _ = parse_saz(self.saz_path)
        cands = detect_correlations(sessions)
        by_var = {c.variable_name: c for c in cands}

        self.assertIn("corr_RequestVerificationToken", by_var)
        self.assertEqual(by_var["corr_RequestVerificationToken"].source_session_id, "002")
        self.assertEqual(by_var["corr_RequestVerificationToken"].extractor_type, "regex")

        self.assertIn("corr_accessToken", by_var)
        self.assertEqual(by_var["corr_accessToken"].source_session_id, "006")
        self.assertEqual(by_var["corr_accessToken"].extractor_type, "json")
        self.assertEqual(by_var["corr_accessToken"].expression, "$.accessToken")

        self.assertIn("corr_orderId", by_var)
        self.assertEqual(by_var["corr_orderId"].expression, "$.data.orderId")


class TestJmxBuilderAndEnhancer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.saz_path = build_synthetic_saz(self.d / "capture.saz", _sample_workflow_entries())

    def test_build_jmx_from_saz_creates_valid_correlated_plan(self):
        out_jmx = self.d / "generated.jmx"
        res = build_jmx_from_saz(self.saz_path, out_jmx)
        self.assertTrue(out_jmx.exists())
        self.assertEqual(res["primary_host"], "app.example.org")
        self.assertEqual(res["total_samplers"], 5)
        self.assertEqual(len(res["correlations_applied"]), 3)
        self.assertEqual(res["think_actions_added"], 2)
        self.assertEqual(res["think_timers_added"], 2)

        info = inspect_jmx_plan(out_jmx)
        self.assertTrue(info["has_cookie_manager"])
        self.assertTrue(info["has_cache_manager"])
        self.assertTrue(info["has_http_defaults"])
        self.assertEqual([t["name"] for t in info["transactions"]], [
            "UJ01_01_OpenLogin",
            "UJ01_02_SubmitLogin",
            "UJ01_03_SearchOrder",
        ])
        for tx in info["transactions"]:
            self.assertTrue(tx["parent_sample"])
            self.assertFalse(tx["include_timers"])

        root = ET.parse(out_jmx).getroot()
        actions = root.findall(".//TestAction")
        self.assertEqual(len(actions), 2)
        for action in actions:
            self.assertEqual(action.find("intProp[@name='ActionProcessor.action']").text, "1")
            self.assertEqual(action.find("intProp[@name='ActionProcessor.target']").text, "0")
            self.assertEqual(
                action.find("stringProp[@name='ActionProcessor.duration']").text,
                "${__Random(3000,5000)}",
            )
        self.assertEqual(root.findall(".//ConstantTimer"), [])

        thread_group = root.find(".//ThreadGroup")
        thread_group_hash_tree = _companion_hash_tree(root, thread_group)
        self.assertEqual(
            [node.tag for node, _ in _jmx_child_pairs(thread_group_hash_tree)],
            ["TransactionController", "TestAction", "TransactionController", "TestAction", "TransactionController"],
        )

        xml_text = out_jmx.read_text(encoding="utf-8")
        # Verify raw secret tokens were replaced by JMeter ${corr_*} variables!
        self.assertNotIn("CfDJ8N_csrfTokenValue_987654321", xml_text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dynamicPayloadToken123", xml_text)
        self.assertNotIn("ord-9f8e7d6c-2026", xml_text)
        self.assertIn("${corr_RequestVerificationToken}", xml_text)
        self.assertIn("Bearer ${corr_accessToken}", xml_text)
        self.assertIn("/api/orders/${corr_orderId}?mode=fast", xml_text)
        self.assertIn("Asserion.test_strings", xml_text)

    def test_build_jmx_can_disable_think_time_actions(self):
        out_jmx = self.d / "no_think_time.jmx"
        build_jmx_from_saz(self.saz_path, out_jmx, include_think_times=False)
        root = ET.parse(out_jmx).getroot()
        self.assertEqual(root.findall(".//TestAction"), [])
        self.assertEqual(root.findall(".//ConstantTimer"), [])

    def test_enhance_existing_jmx_from_saz(self):
        # Build a bare-bones JMX missing CookieManager, CacheManager, correlations, assertions, and UJ01_03
        bare_jmx = self.d / "bare.jmx"
        bare_jmx.write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<jmeterTestPlan version="1.2" properties="5.0" jmeter="5.6.3">
  <hashTree>
    <TestPlan guiclass="TestPlanGui" testclass="TestPlan" testname="Legacy Plan" enabled="true">
      <elementProp name="TestPlan.user_defined_variables" elementType="Arguments" guiclass="ArgumentsPanel" testclass="Arguments" testname="UDV">
        <collectionProp name="Arguments.arguments"/>
      </elementProp>
    </TestPlan>
    <hashTree>
      <ThreadGroup guiclass="ThreadGroupGui" testclass="ThreadGroup" testname="Thread Group" enabled="true">
        <stringProp name="ThreadGroup.num_threads">1</stringProp>
        <stringProp name="ThreadGroup.ramp_time">1</stringProp>
        <elementProp name="ThreadGroup.main_controller" elementType="LoopController" guiclass="LoopControlPanel" testclass="LoopController" testname="LC">
          <stringProp name="LoopController.loops">1</stringProp>
        </elementProp>
      </ThreadGroup>
      <hashTree>
        <TransactionController guiclass="TransactionControllerGui" testclass="TransactionController" testname="UJ01_01_OpenLogin" enabled="true">
          <boolProp name="TransactionController.includeTimers">false</boolProp>
          <boolProp name="TransactionController.parent">true</boolProp>
        </TransactionController>
        <hashTree>
          <HTTPSamplerProxy guiclass="HttpTestSampleGui" testclass="HTTPSamplerProxy" testname="Get Login" enabled="true">
            <stringProp name="HTTPSampler.domain">app.example.org</stringProp>
            <stringProp name="HTTPSampler.protocol">https</stringProp>
            <stringProp name="HTTPSampler.path">/login</stringProp>
            <stringProp name="HTTPSampler.method">GET</stringProp>
          </HTTPSamplerProxy>
          <hashTree/>
        </hashTree>
        <TransactionController guiclass="TransactionControllerGui" testclass="TransactionController" testname="UJ01_02_SubmitLogin" enabled="true">
          <boolProp name="TransactionController.includeTimers">false</boolProp>
          <boolProp name="TransactionController.parent">true</boolProp>
        </TransactionController>
        <hashTree>
          <HTTPSamplerProxy guiclass="HttpTestSampleGui" testclass="HTTPSamplerProxy" testname="Post Login" enabled="true">
            <stringProp name="HTTPSampler.domain">app.example.org</stringProp>
            <stringProp name="HTTPSampler.protocol">https</stringProp>
            <stringProp name="HTTPSampler.path">/login</stringProp>
            <stringProp name="HTTPSampler.method">POST</stringProp>
          </HTTPSamplerProxy>
          <hashTree>
            <ConstantTimer guiclass="ConstantTimerGui" testclass="ConstantTimer" testname="Think Time (3200ms)" enabled="true">
              <stringProp name="ConstantTimer.delay">3200</stringProp>
            </ConstantTimer>
            <hashTree/>
          </hashTree>
        </hashTree>
      </hashTree>
    </hashTree>
  </hashTree>
</jmeterTestPlan>""",
            encoding="utf-8",
        )

        enhanced_jmx = self.d / "bare_enhanced.jmx"
        res = enhance_jmx_from_saz(bare_jmx, self.saz_path, output_jmx=enhanced_jmx)

        self.assertEqual(res["managers_added"], ["HTTP Cookie Manager", "HTTP Cache Manager"])
        self.assertEqual(res["samplers_synced"], 2)
        self.assertIn("corr_RequestVerificationToken", res["extractors_injected"])
        self.assertIn("corr_accessToken", res["extractors_injected"])
        self.assertIn("UJ01_03_SearchOrder", res["transactions_appended"])
        self.assertGreaterEqual(res["assertions_added"], 2)
        self.assertEqual(res["think_actions_added"], 2)
        self.assertEqual(res["think_timers_added"], 2)

        info = inspect_jmx_plan(enhanced_jmx)
        self.assertTrue(info["has_cookie_manager"])
        self.assertTrue(info["has_cache_manager"])
        self.assertEqual(len(info["transactions"]), 3)
        root = ET.parse(enhanced_jmx).getroot()
        self.assertEqual(len(root.findall(".//TestAction")), 2)
        self.assertEqual(root.findall(".//ConstantTimer"), [])
        thread_group = root.find(".//ThreadGroup")
        thread_group_hash_tree = _companion_hash_tree(root, thread_group)
        self.assertEqual(
            [node.tag for node, _ in _jmx_child_pairs(thread_group_hash_tree)],
            ["TransactionController", "TestAction", "TransactionController", "TestAction", "TransactionController"],
        )

        repeated_jmx = self.d / "bare_enhanced_again.jmx"
        repeated_res = enhance_jmx_from_saz(enhanced_jmx, self.saz_path, output_jmx=repeated_jmx)
        self.assertEqual(repeated_res["think_actions_added"], 0)
        self.assertEqual(len(ET.parse(repeated_jmx).getroot().findall(".//TestAction")), 2)


class TestMcpSazToolsAndLiveJmeterSmoke(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_saz_tools_end_to_end(self):
        import jmeter_server

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            saz_path = build_synthetic_saz(d / "flow.saz", _sample_workflow_entries())
            out_jmx = d / "flow.jmx"

            s1 = await jmeter_server.inspect_saz_archive(str(saz_path))
            self.assertIn("UJ01_01_OpenLogin", s1)
            self.assertIn("UJ01_02_SubmitLogin", s1)

            s2 = await jmeter_server.find_saz_correlations(str(saz_path))
            self.assertIn("corr_RequestVerificationToken", s2)
            self.assertIn("corr_accessToken", s2)

            s3 = await jmeter_server.convert_saz_to_jmx(str(saz_path), str(out_jmx))
            self.assertIn("Generated JMX test plan", s3)
            self.assertTrue(out_jmx.exists())

            s4 = await jmeter_server.inspect_jmx_plan(str(out_jmx))
            self.assertIn("CookieManager=True, CacheManager=True", s4)

    @unittest.skipUnless(
        Path("C:/Tools/apache-jmeter-5.6.3/bin/jmeter.bat").exists(),
        "Local JMeter 5.6.3 installation not present",
    )
    def test_generated_jmx_executes_cleanly_in_real_jmeter(self):
        """Verify JMeter 5.6.3 loads every XStream element (TransactionController, JSONPostProcessor,
        RegexExtractor, ResponseAssertion, CookieManager, CacheManager) and passes a live 1-user run."""
        import http.server
        import subprocess
        import threading

        csrf_token = "DynamicCsrf_ABC987654321"
        api_token = "LiveJwtToken_XYZ123456789"

        class MockAppHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/login":
                    body = f'<input type="hidden" name="__RequestVerificationToken" value="{csrf_token}">'.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                if self.path == "/login":
                    if csrf_token not in raw:
                        self.send_response(403)
                        self.end_headers()
                        return
                    resp = json.dumps({"accessToken": api_token}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp)))
                    self.end_headers()
                    self.wfile.write(resp)
                elif self.path.startswith("/api/search"):
                    auth = self.headers.get("Authorization", "")
                    if auth != f"Bearer {api_token}":
                        self.send_response(401)
                        self.end_headers()
                        return
                    resp = b'{"results":[1,2,3]}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp)))
                    self.end_headers()
                    self.wfile.write(resp)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockAppHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # Build a recorded SAZ using DIFFERENT old recorded tokens to prove live correlation works!
            old_csrf = "OldRecordedCsrf_0000001111"
            old_jwt = "OldRecordedJwt_9999998888"
            entries = [
                (
                    "001",
                    f"GET http://127.0.0.1:{port}/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode(),
                    f'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<input type="hidden" name="__RequestVerificationToken" value="{old_csrf}">'.encode(),
                    _make_metadata_xml("Step1_OpenLogin"),
                ),
                (
                    "002",
                    (
                        f"POST http://127.0.0.1:{port}/login HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                        f"user=demo&__RequestVerificationToken={old_csrf}"
                    ).encode(),
                    f'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{"accessToken":"{old_jwt}"}}'.encode(),
                    _make_metadata_xml("Step2_DoLogin"),
                ),
                (
                    "003",
                    (
                        f"POST http://127.0.0.1:{port}/api/search?q=plan HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {old_jwt}\r\n"
                        f"Content-Type: application/json\r\n\r\n"
                        f'{{"filter":"annual"}}'
                    ).encode(),
                    b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"results":[1]}',
                    _make_metadata_xml("Step3_Search"),
                ),
            ]
            saz_file = build_synthetic_saz(d / "live.saz", entries)
            jmx_file = d / "live.jmx"
            jtl_file = d / "live.jtl"
            build_jmx_from_saz(saz_file, jmx_file, include_think_times=False)

            proc = subprocess.run(
                [
                    "C:/Tools/apache-jmeter-5.6.3/bin/jmeter.bat",
                    "-n",
                    "-t",
                    str(jmx_file),
                    "-l",
                    str(jtl_file),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, msg=f"JMeter failed:\n{proc.stdout}\n{proc.stderr}")
            jtl_text = jtl_file.read_text(encoding="utf-8")
            self.assertIn("Step1_OpenLogin,200", jtl_text)
            self.assertIn("Step2_DoLogin,200", jtl_text)
            self.assertIn("Step3_Search,200", jtl_text)
            self.assertNotIn(",false,", jtl_text, msg=f"Unexpected sample failure in JTL:\n{jtl_text}")


if __name__ == "__main__":
    unittest.main()
