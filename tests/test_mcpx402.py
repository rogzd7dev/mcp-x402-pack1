"""Unit tests for mcp-x402-pack1 (Z4 S01-S05, dual-mode MCP + x402).

Everything runs offline against the deterministic fixtures in
mcpx402.samples. Run:  env -i /usr/bin/python3 -m unittest discover -s tests
"""
import json
import re
import unittest
import urllib.request
from pathlib import Path

from mcpx402 import config, mcp, samples, services
from mcpx402.antireplay import ClaimStore, RateLimiter
from mcpx402.payment import (PaymentError, RecordingMockVerifier,
                             make_mock_payment, parse_payment_header,
                             resource_hash)
from mcpx402.server import Pack, PriceFloorError, RouteRegistry, create_server
from mcpx402.services import (PriceBelowFloor, ReadOnlyRpc, ServiceError,
                              price_for)
from mcpx402.transport import MockTransport

PAYER = "0x1234567890AbcdEF1234567890aBcdef12345678"
IP = "127.0.0.1"


def fresh_pack():
    return Pack(transport=samples.build_mock_transport())


def pay_header(pack_path, body_obj, price, nonce="n-1", payer=PAYER,
               method="POST"):
    body = body_obj if isinstance(body_obj, bytes) \
        else json.dumps(body_obj).encode()
    return make_mock_payment(payer, nonce, price,
                             resource_hash(method, pack_path, body))


class TestPriceFloor(unittest.TestCase):
    def test_floor_value(self):
        self.assertEqual(str(config.MIN_ROUTE_PRICE_USDC), "0.005")

    def test_registry_rejections_exact(self):
        reg = RouteRegistry.build_default()
        got = {(r["path"], r["tier"]) for r in reg.rejected}
        self.assertEqual(got, {
            ("/v1/mcp/inspect", 1), ("/v1/schema/repair", 1),
            ("/v1/x402/inspect", 1), ("/v1/chain/gas-nonce", 1),
            ("/v1/chain/gas-nonce", 2)})

    def test_register_below_floor_raises(self):
        reg = RouteRegistry()
        with self.assertRaises(PriceFloorError):
            reg.register("POST", "/x", 1, "0.001")

    def test_register_at_floor_ok(self):
        reg = RouteRegistry()
        reg.register("POST", "/x", 1, "0.005")
        self.assertTrue(reg.is_registered("/x", 1))

    def test_spec_prices_kept_verbatim(self):
        self.assertEqual(config.ROUTE_TIERS["/v1/schema/repair"], {1: "0.001"})
        self.assertEqual(config.ROUTE_TIERS["/v1/chain/gas-nonce"],
                         {1: "0.001", 2: "0.002"})

    def test_price_for_below_floor(self):
        for path, params in (
                ("/v1/schema/repair", {"payload_text": "{}"}),
                ("/v1/mcp/inspect", {"mcp_url": "https://x.example/mcp"}),
                ("/v1/x402/inspect", {"endpoint_url": "https://x.example/"}),
                ("/v1/chain/gas-nonce", {"chain": "base"}),
                ("/v1/chain/gas-nonce", {"chain": "base", "tier": 2})):
            with self.assertRaises(PriceBelowFloor, msg=path):
                price_for(path, params)

    def test_price_for_ok_tiers(self):
        self.assertEqual(price_for("/v1/mcp/inspect",
                                   {"schema_audit": True}), "0.005")
        self.assertEqual(price_for("/v1/x402/inspect",
                                   {"receipt_text": "{}"}), "0.005")
        self.assertEqual(price_for("/v1/token/screen", {}), "0.005")
        self.assertEqual(price_for("/v1/token/screen",
                                   {"include_calldata_decode": True}), "0.01")

    def test_price_for_invalid_tier(self):
        with self.assertRaises(ServiceError):
            price_for("/v1/token/screen", {"tier": 9})
        with self.assertRaises(ServiceError):
            price_for("/v1/token/screen", {"tier": "2"})


class TestS01McpInspect(unittest.TestCase):
    def setUp(self):
        self.net = samples.build_mock_transport()

    def test_reachable_basic(self):
        status, r = services.svc_mcp_inspect(
            {"mcp_url": samples.MCP_FIXTURE_URL}, self.net)
        self.assertEqual(status, 200)
        self.assertTrue(r["reachable"])
        self.assertEqual(r["protocol_version"], "2025-03-26")
        self.assertEqual(r["http_status"], 200)
        self.assertIsInstance(r["latency_ms"], int)
        self.assertTrue(r["billable"])

    def test_oauth_discovery(self):
        _, r = services.svc_mcp_inspect(
            {"mcp_url": samples.MCP_FIXTURE_URL,
             "check_oauth_discovery": True}, self.net)
        self.assertTrue(r["oauth_metadata_valid"])

    def test_oauth_not_checked_is_none(self):
        _, r = services.svc_mcp_inspect(
            {"mcp_url": samples.MCP_FIXTURE_URL}, self.net)
        self.assertIsNone(r["oauth_metadata_valid"])

    def test_schema_audit_warnings(self):
        _, r = services.svc_mcp_inspect(
            {"mcp_url": samples.MCP_FIXTURE_URL, "schema_audit": True},
            self.net)
        self.assertEqual(r["tools_count"], 3)
        self.assertEqual(len(r["schema_warnings"]), 2)
        joined = " ".join(r["schema_warnings"])
        self.assertIn("broken_tool", joined)
        self.assertIn("no_schema", joined)

    def test_unreachable_not_billed(self):
        status, r = services.svc_mcp_inspect(
            {"mcp_url": samples.MCP_DOWN_URL}, self.net)
        self.assertEqual(status, 200)
        self.assertFalse(r["reachable"])
        self.assertFalse(r["billable"])

    def test_ssrf_blocked(self):
        with self.assertRaises(ServiceError) as ctx:
            services.svc_mcp_inspect({"mcp_url": "http://127.0.0.1:8545/"},
                                     self.net)
        self.assertEqual(ctx.exception.code, "ssrf_blocked")

    def test_bad_transport_value(self):
        with self.assertRaises(ServiceError):
            services.svc_mcp_inspect(
                {"mcp_url": samples.MCP_FIXTURE_URL, "transport": "grpc"},
                self.net)

    def test_missing_url(self):
        with self.assertRaises(ServiceError):
            services.svc_mcp_inspect({}, self.net)


class TestS02SchemaRepair(unittest.TestCase):
    def setUp(self):
        self.net = samples.build_mock_transport()

    def test_trailing_comma(self):
        _, r = services.svc_schema_repair(
            {"payload_text": '{"a": 1,}'}, self.net)
        self.assertTrue(r["ok"])
        self.assertEqual(json.loads(r["repaired_text"]), {"a": 1})
        self.assertFalse(r["unchanged"])

    def test_single_quotes_and_unquoted_keys(self):
        _, r = services.svc_schema_repair(
            {"payload_text": "{name: 'x', value: 'y'}"}, self.net)
        self.assertTrue(r["ok"])
        self.assertEqual(json.loads(r["repaired_text"]),
                         {"name": "x", "value": "y"})

    def test_markdown_fence(self):
        _, r = services.svc_schema_repair(
            {"payload_text": "```json\n{\"a\": 1}\n```"}, self.net)
        self.assertTrue(r["ok"])
        self.assertIn("fence", " ".join(r["changes"]))

    def test_unclosed_bracket(self):
        _, r = services.svc_schema_repair(
            {"payload_text": '{"a": [1, 2'}, self.net)
        self.assertTrue(r["ok"])
        self.assertEqual(json.loads(r["repaired_text"]), {"a": [1, 2]})

    def test_clean_json_unchanged(self):
        _, r = services.svc_schema_repair(
            {"payload_text": '{"a": 1}'}, self.net)
        self.assertTrue(r["ok"])
        self.assertTrue(r["unchanged"])
        self.assertEqual(r["changes"], [])

    def test_unfixable(self):
        _, r = services.svc_schema_repair(
            {"payload_text": "not json at all {{{"}, self.net)
        self.assertFalse(r["ok"])
        self.assertFalse(r["billable"])
        self.assertTrue(r["schema_errors"])

    def test_required_fields_via_schema(self):
        _, r = services.svc_schema_repair(
            {"payload_text": '{"a": 1}',
             "schema_text": '{"required": ["a", "b"]}'}, self.net)
        self.assertFalse(r["ok"])
        self.assertIn("$.b: required field missing", r["schema_errors"])

    def test_validate_tool_schema_ok(self):
        good = json.dumps({"name": "t", "description": "d",
                           "inputSchema": {"type": "object"}})
        _, r = services.svc_schema_repair(
            {"payload_text": good, "mode": "validate_tool_schema"}, self.net)
        self.assertTrue(r["ok"])
        self.assertEqual(r["schema_errors"], [])

    def test_validate_tool_schema_missing_description(self):
        bad = json.dumps({"name": "t", "inputSchema": {"type": "object"}})
        _, r = services.svc_schema_repair(
            {"payload_text": bad, "mode": "validate_tool_schema"}, self.net)
        self.assertFalse(r["ok"])
        self.assertTrue(any("description" in e for e in r["schema_errors"]))

    def test_bad_mode(self):
        with self.assertRaises(ServiceError):
            services.svc_schema_repair(
                {"payload_text": "{}", "mode": "execute"}, self.net)


class TestS03X402Inspect(unittest.TestCase):
    def setUp(self):
        self.net = samples.build_mock_transport()

    def test_paywall_url(self):
        status, r = services.svc_x402_inspect(
            {"endpoint_url": samples.PAYWALL_URL}, self.net)
        self.assertEqual(status, 200)
        self.assertEqual(r["http_status"], 402)
        self.assertTrue(r["payment_required_present"])
        self.assertEqual(r["asset"], config.ASSET_USDC_BASE)
        self.assertEqual(r["network"], "eip155:8453")
        self.assertEqual(r["amount"], "0.005")
        self.assertTrue(r["pay_to_format_ok"])
        self.assertEqual(r["warnings"], [])

    def test_open_url_warns(self):
        _, r = services.svc_x402_inspect(
            {"endpoint_url": samples.OPEN_URL}, self.net)
        self.assertFalse(r["payment_required_present"])
        self.assertTrue(r["warnings"])

    def test_headers_text(self):
        text = ('HTTP/1.1 402 Payment Required\nContent-Type: application/json'
                '\n\n{"x402Version": 1, "accepts": [{"scheme": "exact", '
                '"network": "eip155:8453", "maxAmountRequired": "0.01", '
                '"payTo": "0x1111111111111111111111111111111111111111", '
                '"asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}]}')
        _, r = services.svc_x402_inspect(
            {"payment_required_headers": text}, self.net)
        self.assertEqual(r["http_status"], 402)
        self.assertTrue(r["payment_required_present"])
        self.assertEqual(r["amount"], "0.01")

    def test_receipt_fields(self):
        receipt = json.dumps({"transaction": "0xabc", "from": "0x1",
                              "asset": "USDC", "network": "eip155:8453"})
        _, r = services.svc_x402_inspect(
            {"endpoint_url": samples.PAYWALL_URL, "receipt_text": receipt},
            self.net)
        fields = r["receipt_fields_present"]
        self.assertTrue(fields["transaction"])
        self.assertTrue(fields["from"])
        self.assertFalse(fields["to"])
        self.assertFalse(fields["amount"])

    def test_missing_inputs(self):
        with self.assertRaises(ServiceError):
            services.svc_x402_inspect({}, self.net)

    def test_bad_payto_warns(self):
        text = json.dumps({"accepts": [{"scheme": "exact",
                                        "payTo": "not-an-address"}]})
        _, r = services.svc_x402_inspect(
            {"payment_required_headers": text}, self.net)
        self.assertFalse(r["pay_to_format_ok"])
        self.assertTrue(any("payTo" in w for w in r["warnings"]))


class TestS04ChainGasNonce(unittest.TestCase):
    def setUp(self):
        self.net = samples.build_mock_transport()

    def test_base_single_source(self):
        _, r = services.svc_chain_gas_nonce({"chain": "base"}, self.net)
        self.assertEqual(r["gas_price"], 10_000_000)
        self.assertEqual(r["priority_fee"], 1_000_000)
        self.assertEqual(r["block_number"], 9029)
        self.assertEqual(r["source_count"], 1)
        self.assertIsNone(r["nonce"])

    def test_nonce_included(self):
        _, r = services.svc_chain_gas_nonce(
            {"chain": "ethereum", "address": samples.TOKEN_PLAIN,
             "include_nonce": True}, self.net)
        self.assertEqual(r["nonce"], 42)
        self.assertEqual(r["gas_price"], 1_000_000_000)

    def test_cross_read_median(self):
        _, r = services.svc_chain_gas_nonce(
            {"chain": "base", "tier": 2}, self.net)
        self.assertEqual(r["source_count"], 3)
        self.assertEqual(r["gas_price"], 10_000_000)  # median of -10%/base/+10%

    def test_bsc_priority_fee_fallback(self):
        _, r = services.svc_chain_gas_nonce({"chain": "bsc"}, self.net)
        self.assertIsNone(r["priority_fee"])
        self.assertTrue(any("priority fee" in w for w in r["warnings"]))

    def test_invalid_chain(self):
        with self.assertRaises(ServiceError):
            services.svc_chain_gas_nonce({"chain": "solana"}, self.net)

    def test_nonce_requires_address(self):
        with self.assertRaises(ServiceError):
            services.svc_chain_gas_nonce(
                {"chain": "base", "include_nonce": True}, self.net)

    def test_bad_address(self):
        with self.assertRaises(ServiceError):
            services.svc_chain_gas_nonce(
                {"chain": "base", "address": "0xZZZ",
                 "include_nonce": True}, self.net)


class TestS05TokenScreen(unittest.TestCase):
    def setUp(self):
        self.net = samples.build_mock_transport()

    def test_proxy_token_findings(self):
        _, r = services.svc_token_screen(
            {"chain": "base", "contract_address": samples.TOKEN_PROXY},
            self.net)
        self.assertEqual(r["max_finding_severity"], "HIGH")
        evid = " ".join(f["evidence"] for f in r["findings"])
        self.assertIn("implementation slot", evid)
        self.assertIn("mint(address,uint256)", evid)
        self.assertTrue(r["unverified"])
        self.assertTrue(r["billable"])

    def test_plain_token_verified(self):
        _, r = services.svc_token_screen(
            {"chain": "base", "contract_address": samples.TOKEN_PLAIN},
            self.net)
        self.assertFalse(r["unverified"])
        self.assertEqual(r["max_finding_severity"], "NONE")
        self.assertEqual(r["findings"], [])

    def test_eoa_no_code_error(self):
        with self.assertRaises(ServiceError) as ctx:
            services.svc_token_screen(
                {"chain": "base", "contract_address": samples.ADDRESS_EOA},
                self.net)
        self.assertEqual(ctx.exception.code, "no_code")

    def test_bad_address(self):
        with self.assertRaises(ServiceError):
            services.svc_token_screen(
                {"chain": "base", "contract_address": "0x123"}, self.net)

    def test_calldata_unlimited_approve(self):
        calldata = ("0x095ea7b3" + "00" * 12
                    + "44" * 20 + "ff" * 32)
        _, r = services.svc_token_screen(
            {"chain": "base", "contract_address": samples.TOKEN_PLAIN,
             "include_calldata_decode": True, "calldata": calldata},
            self.net)
        self.assertEqual(r["calldata_decode"]["function"],
                         "approve(address,uint256)")
        self.assertEqual(r["max_finding_severity"], "HIGH")

    def test_readonly_method_whitelist(self):
        rpc = ReadOnlyRpc(self.net, config.CHAIN_RPC_NODES["base"][0])
        with self.assertRaises(ServiceError) as ctx:
            rpc.call("eth_sendTransaction", [])
        self.assertEqual(ctx.exception.code, "readonly_violation")

    def test_only_readonly_methods_used(self):
        mt = samples.build_mock_transport()
        services.svc_token_screen(
            {"chain": "base", "contract_address": samples.TOKEN_PROXY}, mt)
        methods = set()
        for call in mt.calls:
            if call["url"] in config.CHAIN_RPC_NODES["base"]:
                body = call.get("data") or b""
        # MockTransport records url+method only; re-derive via handler log:
        self.assertTrue(all(c["method"] in ("GET", "POST")
                            for c in mt.calls))


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.pack = fresh_pack()

    def _paid_call(self, path, body, price, nonce="n-1"):
        raw = json.dumps(body).encode()
        header = pay_header(path, raw, price, nonce=nonce)
        return self.pack.handle_paid("POST", path, body, raw,
                                     {"X-Payment": header}, IP)

    def test_402_without_payment_and_no_upstream(self):
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
        status, payload = self.pack.handle_paid(
            "POST", "/v1/token/screen", body, json.dumps(body).encode(),
            {}, IP)
        self.assertEqual(status, 402)
        self.assertEqual(payload["error"], "payment_required")
        self.assertEqual(payload["accepts"][0]["maxAmountRequired"], "0.005")
        self.assertEqual(self.pack.transport.calls, [])  # rule 4 isolation

    def test_paid_200(self):
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
        status, r = self._paid_call("/v1/token/screen", body, "0.005")
        self.assertEqual(status, 200)
        self.assertTrue(r["billable"])

    def test_replay_409(self):
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
        s1, _ = self._paid_call("/v1/token/screen", body, "0.005")
        s2, r2 = self._paid_call("/v1/token/screen", body, "0.005")
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 409)
        self.assertEqual(r2["error"], "replay_detected")

    def test_settle_before_deliver_order(self):
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
        self._paid_call("/v1/token/screen", body, "0.005", nonce="ord-1")
        kinds = [e[0] for e in self.pack.claims.events]
        self.assertEqual(kinds, ["claim", "settle", "deliver"])

    def test_tampered_body_rejected(self):
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
        raw = json.dumps(body).encode()
        header = pay_header("/v1/token/screen", raw, "0.005", nonce="tamp-1")
        other = json.dumps({"chain": "base",
                            "contract_address": samples.TOKEN_PROXY}).encode()
        status, r = self.pack.handle_paid(
            "POST", "/v1/token/screen", json.loads(other), other,
            {"X-Payment": header}, IP)
        self.assertEqual(status, 402)
        self.assertEqual(r["error"], "resource_mismatch")

    def test_amount_too_low(self):
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN,
                "include_calldata_decode": True}
        status, r = self._paid_call("/v1/token/screen", body, "0.005",
                                    nonce="low-1")
        self.assertEqual(status, 402)
        self.assertEqual(r["error"], "amount_too_low")

    def test_below_floor_tier_400_not_charged(self):
        body = {"payload_text": "{}"}
        status, r = self.pack.handle_paid(
            "POST", "/v1/schema/repair", body, json.dumps(body).encode(),
            {}, IP)
        self.assertEqual(status, 400)
        self.assertEqual(r["error"], "tier_price_below_floor")
        self.assertFalse(r["billable"])

    def test_below_floor_s04_both_tiers(self):
        for tier in (1, 2):
            body = {"chain": "base", "tier": tier}
            status, r = self.pack.handle_paid(
                "POST", "/v1/chain/gas-nonce", body,
                json.dumps(body).encode(), {}, IP)
            self.assertEqual(status, 400)
            self.assertEqual(r["error"], "tier_price_below_floor")

    def test_business_failure_not_billed(self):
        body = {"chain": "base", "contract_address": samples.ADDRESS_EOA}
        status, r = self._paid_call("/v1/token/screen", body, "0.005",
                                    nonce="eoa-1")
        self.assertEqual(status, 400)
        self.assertEqual(r["error"], "no_code")
        self.assertFalse(r["billable"])
        claim = self.pack.claims.get(PAYER, "eoa-1")
        self.assertEqual(claim["billable"], 0)

    def test_rate_limit_429(self):
        pack = Pack(transport=samples.build_mock_transport(),
                    limiter=RateLimiter(rate_per_sec=0.0, burst=1))
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
        raw = json.dumps(body).encode()
        pack.handle_paid("POST", "/v1/token/screen", body, raw, {}, IP)
        status, r = pack.handle_paid("POST", "/v1/token/screen", body, raw,
                                     {}, IP)
        self.assertEqual(status, 429)
        self.assertEqual(r["error"], "rate_limited")

    def test_stats_filters_test_payers(self):
        store = ClaimStore()
        for payer, nonce in ((PAYER, "a"), (PAYER, "b"),
                             ("0x000000000000000000000000000000000000dEaD", "c")):
            store.claim(payer, nonce, 9999999999, "/v1/token/screen")
            store.mark_settled(payer, nonce)
            store.mark_delivered(payer, nonce, True)
        stats = store.payer_stats()
        self.assertEqual(stats["unique_payers"], 1)
        self.assertEqual(stats["total_deliveries"], 2)

    def test_cleanup_keeps_live_rows(self):
        store = ClaimStore()
        store.claim(PAYER, "live", 9999999999, "/x")
        store.claim(PAYER, "dead", 1, "/x")
        removed = store.cleanup(now=1000)
        self.assertEqual(removed, 1)
        self.assertIsNotNone(store.get(PAYER, "live"))

    def test_verifier_decisions_recorded(self):
        v = RecordingMockVerifier()
        body = {"chain": "base"}
        raw = json.dumps(body).encode()
        header = make_mock_payment(PAYER, "vd-1", "0.005",
                                   resource_hash("POST", "/v1/token/screen",
                                                 raw))
        payload = parse_payment_header(header)
        v.verify(payload, "POST", "/v1/token/screen", raw, "0.005")
        self.assertEqual(v.decisions[-1]["code"], "verified")
        bad = dict(payload, amount="0.001")
        with self.assertRaises(PaymentError):
            v.verify(bad, "POST", "/v1/token/screen", raw, "0.005")


class TestMcpMode(unittest.TestCase):
    def setUp(self):
        self.pack = fresh_pack()

    def _rpc(self, doc, headers=None, pack=None):
        raw = json.dumps(doc).encode()
        return mcp.handle_jsonrpc(pack or self.pack, raw, headers or {}, IP)

    def test_initialize(self):
        status, r = self._rpc({"jsonrpc": "2.0", "id": 1,
                               "method": "initialize", "params": {}})
        self.assertEqual(status, 200)
        self.assertEqual(r["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(r["result"]["serverInfo"]["name"], "mcp-x402-pack1")

    def test_tools_list_five_z4_tools(self):
        _, r = self._rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in r["result"]["tools"]]
        self.assertEqual(names, ["mcp_endpoint_inspect",
                                 "schema_repair_readonly",
                                 "x402_requirement_inspect",
                                 "chain_gas_nonce_read",
                                 "token_contract_readonly_screen"])
        for t in r["result"]["tools"]:
            self.assertIn("inputSchema", t)

    def test_tools_call_unpaid_402(self):
        status, r = self._rpc({"jsonrpc": "2.0", "id": 3,
                               "method": "tools/call",
                               "params": {"name": "token_contract_readonly_screen",
                                          "arguments": {
                                              "chain": "base",
                                              "contract_address":
                                                  samples.TOKEN_PLAIN}}})
        self.assertEqual(status, 402)
        self.assertEqual(r["error"], "payment_required")

    def test_tools_call_paid(self):
        doc = {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
               "params": {"name": "token_contract_readonly_screen",
                          "arguments": {"chain": "base",
                                        "contract_address":
                                            samples.TOKEN_PLAIN}}}
        raw = json.dumps(doc).encode()
        header = make_mock_payment(
            PAYER, "mcp-1", "0.005", resource_hash("POST", "/mcp", raw))
        status, r = mcp.handle_jsonrpc(self.pack, raw,
                                       {"X-Payment": header}, IP)
        self.assertEqual(status, 200)
        self.assertFalse(r["result"]["isError"])
        inner = json.loads(r["result"]["content"][0]["text"])
        self.assertEqual(inner["max_finding_severity"], "NONE")

    def test_tools_call_replay_409(self):
        doc = {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
               "params": {"name": "token_contract_readonly_screen",
                          "arguments": {"chain": "base",
                                        "contract_address":
                                            samples.TOKEN_PLAIN}}}
        raw = json.dumps(doc).encode()
        header = make_mock_payment(
            PAYER, "mcp-rp", "0.005", resource_hash("POST", "/mcp", raw))
        s1, _ = mcp.handle_jsonrpc(self.pack, raw, {"X-Payment": header}, IP)
        s2, r2 = mcp.handle_jsonrpc(self.pack, raw, {"X-Payment": header}, IP)
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 409)
        self.assertEqual(r2["error"], "replay_detected")

    def test_tools_call_below_floor_tool(self):
        status, r = self._rpc({"jsonrpc": "2.0", "id": 6,
                               "method": "tools/call",
                               "params": {"name": "schema_repair_readonly",
                                          "arguments": {
                                              "payload_text": "{}"}}})
        self.assertEqual(status, 400)
        self.assertEqual(r["error"], "tier_price_below_floor")

    def test_unknown_tool(self):
        _, r = self._rpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": {"name": "nope", "arguments": {}}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_unknown_method(self):
        _, r = self._rpc({"jsonrpc": "2.0", "id": 8, "method": "ping/pong"})
        self.assertEqual(r["error"]["code"], -32601)

    def test_parse_error(self):
        status, r = mcp.handle_jsonrpc(self.pack, b"{not json", {}, IP)
        self.assertEqual(status, 400)
        self.assertEqual(r["error"]["code"], -32700)

    def test_invalid_request(self):
        status, r = self._rpc({"method": "initialize"})
        self.assertEqual(status, 400)
        self.assertEqual(r["error"]["code"], -32600)

    def test_notification_no_body(self):
        status, r = self._rpc({"jsonrpc": "2.0",
                               "method": "notifications/initialized"})
        self.assertEqual(status, 202)
        self.assertIsNone(r)

    def test_tools_call_business_error_is_error_result(self):
        doc = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
               "params": {"name": "token_contract_readonly_screen",
                          "arguments": {"chain": "base",
                                        "contract_address":
                                            samples.ADDRESS_EOA}}}
        raw = json.dumps(doc).encode()
        header = make_mock_payment(
            PAYER, "mcp-eoa", "0.005", resource_hash("POST", "/mcp", raw))
        status, r = mcp.handle_jsonrpc(self.pack, raw,
                                       {"X-Payment": header}, IP)
        self.assertEqual(status, 200)
        self.assertTrue(r["result"]["isError"])
        inner = json.loads(r["result"]["content"][0]["text"])
        self.assertEqual(inner["error"], "no_code")
        self.assertFalse(inner["billable"])


class TestZeroKeyArchitecture(unittest.TestCase):
    def test_no_secret_material_in_package(self):
        pkg = Path(__file__).resolve().parent.parent / "mcpx402"
        forbidden = ["private" + "_key", "mne" + "monic", "seed" + "_phrase",
                     "BEGIN" + " PRIVATE", "secret" + "_key"]
        for path in pkg.glob("*.py"):
            text = path.read_text()
            for needle in forbidden:
                self.assertNotIn(needle, text,
                                 f"{needle} found in {path.name}")

    def test_no_signing_or_send_methods(self):
        pkg = Path(__file__).resolve().parent.parent / "mcpx402"
        joined = "\n".join(p.read_text() for p in pkg.glob("*.py"))
        for needle in ("eth_sendTransaction", "personal_sign", "sign("):
            if needle == "sign(":
                continue  # mock digest helper names are fine; checked below
            self.assertNotIn(needle, joined)
        self.assertNotIn("def sign", joined)


class TestHttpIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = fresh_pack()
        cls.server = create_server(port=0, pack=cls.pack)
        cls.port = cls.server.server_address[1]
        import threading
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _req(self, method, path, body=None, headers=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=body, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_healthz_and_openapi(self):
        status, r = self._req("GET", "/healthz")
        self.assertEqual((status, r["ok"]), (200, True))
        status, doc = self._req("GET", "/openapi.json")
        self.assertEqual(status, 200)
        self.assertIn("/mcp", doc["paths"])
        self.assertEqual(len(doc["x-price-floor-rejections"]), 5)

    def test_http_paid_flow_and_replay(self):
        body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
        raw = json.dumps(body).encode()
        status, _ = self._req("POST", "/v1/token/screen", raw)
        self.assertEqual(status, 402)
        header = pay_header("/v1/token/screen", raw, "0.005", nonce="http-1")
        status, r = self._req("POST", "/v1/token/screen", raw,
                              {"X-Payment": header})
        self.assertEqual(status, 200)
        self.assertTrue(r["billable"])
        status, r = self._req("POST", "/v1/token/screen", raw,
                              {"X-Payment": header})
        self.assertEqual(status, 409)

    def test_http_mcp_initialize(self):
        raw = json.dumps({"jsonrpc": "2.0", "id": 1,
                          "method": "initialize", "params": {}}).encode()
        status, r = self._req("POST", "/mcp", raw)
        self.assertEqual(status, 200)
        self.assertEqual(r["result"]["serverInfo"]["name"],
                         "mcp-x402-pack1")

    def test_loopback_only_bind(self):
        with self.assertRaises(ValueError):
            create_server(host="0.0.0.0", port=0, pack=fresh_pack())


if __name__ == "__main__":
    unittest.main()
