"""Hostile and awkward input to the five tools."""
import json
import unittest

from mcpx402 import config
from mcpx402.services import (_ADMIN_SLOT, _BEACON_SLOT, _IMPL_SLOT,
                              ServiceError, svc_chain_gas_nonce,
                              svc_mcp_inspect, svc_schema_repair,
                              svc_token_screen, svc_x402_inspect)
from mcpx402.transport import MockTransport, TransportError

URL = "https://mcp.example/mcp"
TOKEN = "0x" + "a" * 40
NODE = config.CHAIN_RPC_NODES["base"][0]


def rpc_node(results):
    """A node answering each method from results: a value or a full body."""
    def answer(method, data):
        request = json.loads(data)
        value = results[request["method"]]
        if isinstance(value, dict) and "slots" in value:
            value = value["slots"].get(request["params"][1], "0x" + "0" * 64)
        body = value if isinstance(value, bytes) else \
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": value, "error": None}).encode()
        return 200, body
    return answer


class TestSchemaRepairKeepsData(unittest.TestCase):
    def _run(self, text, **more):
        return svc_schema_repair({"payload_text": text, **more}, None)[1]

    def test_valid_json_is_returned_unchanged(self):
        for text in ('{"a": "x, ]", "b": "{k: 1}"}', '{"a": "{"}',
                     ' {"a": "it\'s: \'q\'"} '):
            with self.subTest(text=text):
                out = self._run(text)
                self.assertEqual(out["repaired_text"], text)
                self.assertEqual((out["ok"], out["unchanged"]), (True, True))

    def test_repairs_leave_string_contents_alone(self):
        for text, data in (
                ('{"a": "x, ]",}', {"a": "x, ]"}),
                ('{a: "{k: 1, j: 2}"}', {"a": "{k: 1, j: 2}"}),
                ('{"a": "{", "b": [1', {"a": "{", "b": [1]}),
                ("{'a': 'say \"hi\"', 'b': ['c']}", {"a": 'say "hi"', "b": ["c"]})):
            with self.subTest(text=text):
                out = self._run(text)
                self.assertTrue(out["ok"], out)
                self.assertEqual(json.loads(out["repaired_text"]), data)

    def test_unusable_text_and_schema_are_reported(self):
        for text in ('{"a": NaN}', "[" * 200000, "{{{not json"):
            out = self._run(text)
            self.assertEqual((out["ok"], out["billable"]), (False, False))
        out = self._run("{}", schema_text='{"required": 5}')
        self.assertEqual(out["schema_errors"], ["schema_text: required is not an array"])


class TestMcpInspectUpstream(unittest.TestCase):
    def _run(self, first, second=b"{}", **more):
        answers = [first, second]
        transport = MockTransport({
            URL: lambda method, data: (200, answers[json.loads(data)["id"] - 1]),
            "https://mcp.example/.well-known/oauth-authorization-server": (200, b"[1]")})
        return svc_mcp_inspect({"mcp_url": URL, **more}, transport)[1]

    def test_bad_answers_are_a_diagnostic_not_a_crash(self):
        for raw in (b"[]", b"5", b"null", b'{"result": null}', b"[" * 200000, b"\xff"):
            with self.subTest(raw=raw[:10]):
                out = self._run(raw)
                self.assertEqual((out["reachable"], out["billable"]), (False, False))

    def test_failed_audit_is_not_billed(self):
        hello = b'{"result": {"protocolVersion": "2025-03-26"}}'
        self.assertIs(self._run(hello, check_oauth_discovery=True)["oauth_metadata_valid"],
                      False)
        for raw in (b"[]", b'{"result": null}', b'{"result": {"tools": 5}}', b"\xff",
                    b'{"error": {"code": -32600}}'):
            with self.subTest(raw=raw):
                out = self._run(hello, raw, schema_audit=True)
                self.assertEqual((out["reachable"], out["billable"]), (True, False))
                self.assertIsNone(out["tools_count"])
        out = self._run(hello, b'{"result": {"tools": ["x"]}}', schema_audit=True)
        self.assertEqual(out["schema_warnings"], ["tools/list entry is not an object"])
        self.assertTrue(out["billable"])


class TestX402InspectInput(unittest.TestCase):
    ACCEPTS = '{"accepts": [{"payTo": "0x%s", "asset": "A"}]}' % ("1" * 40)

    def test_copied_crlf_response_is_read(self):
        text = "HTTP/1.1 402 Payment Required\r\nX-A: 1\r\n\r\n" + self.ACCEPTS
        out = svc_x402_inspect({"payment_required_headers": text}, None)[1]
        self.assertEqual((out["http_status"], out["payment_required_present"],
                          out["pay_to_format_ok"]), (402, True, True))

    def test_odd_shapes_are_reported_not_crashed_on(self):
        for accepts in ('"x"', "[1]", '{"a": 1}', "5"):
            with self.subTest(accepts=accepts):
                text = "HTTP/1.1 402 X\n\n" + '{"accepts": %s}' % accepts
                out = svc_x402_inspect({"payment_required_headers": text}, None)[1]
                self.assertFalse(out["payment_required_present"])
                self.assertEqual(out["accepts"], [])
        for params in ({"payment_required_headers": ["x"]},
                       {"payment_required_headers": "x", "receipt_text": {}}):
            with self.assertRaises(ServiceError) as caught:
                svc_x402_inspect(params, None)
            self.assertEqual(caught.exception.status, 400)


class TestRpcAnswers(unittest.TestCase):
    def _screen(self, code="0x6001", slots=None, explorer=None, **more):
        routes = {NODE: rpc_node({"eth_getCode": code,
                                  "eth_getStorageAt": {"slots": slots or {}}})}
        if explorer is not None:
            routes[config.EXPLORER_VERIFY_URL.format(address=TOKEN)] = (200, explorer)
        return svc_token_screen({"contract_address": TOKEN, **more},
                                MockTransport(routes))[1]

    def test_empty_slot_in_any_spelling_is_not_a_finding(self):
        for empty in ("0x", "0x0", "0x" + "0" * 64):
            out = self._screen(slots=dict.fromkeys(
                (_IMPL_SLOT, _ADMIN_SLOT, _BEACON_SLOT), empty))
            self.assertEqual((out["findings"], out["max_finding_severity"]), ([], "NONE"))
        out = self._screen(slots={_IMPL_SLOT: "0x" + "2" * 64})
        self.assertEqual(out["max_finding_severity"], "HIGH")

    def test_source_check_that_did_not_run_is_not_a_finding(self):
        for explorer in (None, b"[]", b"\xff"):
            out = self._screen(explorer=explorer)
            self.assertIsNone(out["unverified"])
            self.assertIn("source verification could not be checked", out["limitations"])
        out = self._screen(explorer=b'{"status": "0"}')
        self.assertIs(out["unverified"], True)
        self.assertEqual(out["max_finding_severity"], "LOW")

    def test_unusable_node_answers_are_upstream_errors(self):
        for code in (None, 5, "", "xyz", "0x123", "0xzz", b"[]", b"[" * 200000,
                     b'{"error": "busy"}', b'{"error": {"message": "busy"}}'):
            with self.subTest(code=code if not isinstance(code, bytes) else code[:12]):
                with self.assertRaises(ServiceError) as caught:
                    self._screen(code=code)
                self.assertEqual(caught.exception.status, 502)

    def test_calldata_must_be_hex(self):
        approve = "0x095ea7b3" + "0" * 24 + "1" * 40
        out = self._screen(include_calldata_decode=True, calldata=approve + "f" * 64)
        self.assertEqual(out["calldata_decode"]["spender"], "0x" + "1" * 40)
        for calldata in (approve + "z" * 64, "0x095ea7b", ["x"], None):
            out = self._screen(include_calldata_decode=True, calldata=calldata)
            self.assertIsNone(out["calldata_decode"])

    def test_gas_read_skips_a_node_with_an_unusable_answer(self):
        nodes = config.CHAIN_RPC_NODES["base"]
        good = {"eth_gasPrice": "0xa", "eth_maxPriorityFeePerGas": None,
                "eth_blockNumber": "0x"}
        routes = {nodes[0]: rpc_node({**good, "eth_gasPrice": None}),
                  nodes[1]: rpc_node(good), nodes[2]: TransportError("down")}
        out = svc_chain_gas_nonce({"chain": "base", "tier": 2}, MockTransport(routes))[1]
        self.assertEqual((out["gas_price"], out["priority_fee"], out["source_count"]),
                         (10, None, 1))
        self.assertEqual(len(out["warnings"]), 3)

    def test_parameters_of_the_wrong_type_are_400(self):
        for service, params in ((svc_chain_gas_nonce, {"chain": ["base"]}),
                                (svc_token_screen, {"chain": {}, "contract_address": TOKEN}),
                                (svc_token_screen, {"contract_address": TOKEN + "\n"})):
            with self.assertRaises(ServiceError) as caught:
                service(params, None)
            self.assertEqual(caught.exception.status, 400)


if __name__ == "__main__":
    unittest.main()
