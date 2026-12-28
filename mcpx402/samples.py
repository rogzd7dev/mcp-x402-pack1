"""Deterministic offline fixtures + a MockTransport builder.

Every upstream the five services can touch (a fixture MCP server, a
fixture x402 paywall, five chains of public RPC nodes, token contracts
on Base, an explorer verification fixture) is answered here from local
data, so the whole pack -- tests and demo alike -- runs with zero real
network access. Fixture values are fixed constants; tests assert them
verbatim.
"""
import json

from . import config
from .transport import MockTransport, TransportError

# ---------------------------------------------------------------------------
# Fixture MCP server (S01 target)
# ---------------------------------------------------------------------------
MCP_FIXTURE_URL = "https://mcp-fixture.example/mcp"
MCP_FIXTURE_ORIGIN = "https://mcp-fixture.example"
MCP_DOWN_URL = "https://mcp-down.example/mcp"

_FIXTURE_TOOLS = [
    {"name": "echo",
     "description": "Echo the input back.",
     "inputSchema": {"type": "object",
                     "properties": {"text": {"type": "string"}}}},
    {"name": "broken_tool",  # missing description -> schema warning
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "no_schema",  # missing inputSchema -> schema warning
     "description": "A tool without an input schema."},
]


def _mcp_fixture(method, data):
    try:
        req = json.loads(data.decode("utf-8")) if data else {}
    except ValueError:
        req = {}
    rpc_method = req.get("method")
    rid = req.get("id", 1)
    if rpc_method == "initialize":
        result = {"protocolVersion": "2025-03-26",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "fixture-mcp", "version": "1.0.0"}}
    elif rpc_method == "tools/list":
        result = {"tools": _FIXTURE_TOOLS}
    else:
        body = {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "method not found"}}
        return 200, json.dumps(body).encode()
    return 200, json.dumps({"jsonrpc": "2.0", "id": rid,
                            "result": result}).encode()


_OAUTH_METADATA = {
    "issuer": MCP_FIXTURE_ORIGIN,
    "authorization_endpoint": MCP_FIXTURE_ORIGIN + "/oauth/authorize",
    "token_endpoint": MCP_FIXTURE_ORIGIN + "/oauth/token",
    "response_types_supported": ["code"],
}

# ---------------------------------------------------------------------------
# Fixture x402 paywall (S03 target)
# ---------------------------------------------------------------------------
PAYWALL_URL = "https://paywall-fixture.example/v1/data"
OPEN_URL = "https://paywall-fixture.example/v1/open"

_PAYWALL_BODY = {
    "x402Version": 1,
    "error": "payment_required",
    "accepts": [{
        "scheme": "exact",
        "network": "eip155:8453",
        "maxAmountRequired": "0.005",
        "resource": "/v1/data",
        "payTo": "0x1111111111111111111111111111111111111111",
        "asset": config.ASSET_USDC_BASE,
        "maxTimeoutSeconds": 30,
    }],
}

# ---------------------------------------------------------------------------
# Chain RPC fixtures (S04, and S05 on Base)
# ---------------------------------------------------------------------------
# chain -> (gas_price_wei, priority_fee_wei or None, block_number, nonce)
CHAIN_FIXTURES = {
    "ethereum": (1_000_000_000, 100_000_000, 4660, 42),
    "base": (10_000_000, 1_000_000, 9029, 7),
    "arbitrum": (100_000_000, 0, 13398, 17),
    "bsc": (1_000_000_000, None, 17767, 9),   # no priority-fee method
    "polygon": (100_000_000_000, 13_000_000, 22136, 3),
}

# Token fixtures on Base (S05). Bytecode is synthetic hex carrying the
# canonical 4-byte selectors the screen scans for.
TOKEN_PROXY = "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa"
TOKEN_PLAIN = "0xBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBb"
ADDRESS_EOA = "0xCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCc"

_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"

_PROXY_CODE = (
    "0x608060405234801561001057600080fd5b50"
    "6340c10f19"          # mint(address,uint256)
    "600052"
    "638456cb59"          # pause()
    "600052"
    "633659cfe6"          # upgradeTo(address)
    "600052"
    "63a9059cbb"          # transfer(address,uint256) -- benign
    "60005200"
)
_PLAIN_CODE = (
    "0x608060405234801561001057600080fd5b50"
    "63a9059cbb"          # transfer
    "600052"
    "6370a08231"          # balanceOf(address)
    "60005200"
)

_TOKEN_STATE = {
    TOKEN_PROXY.lower(): {
        "code": _PROXY_CODE,
        "storage": {
            _IMPL_SLOT: "0x" + "00" * 12 + "22" * 20,
            _ADMIN_SLOT: "0x" + "00" * 12 + "33" * 20,
        },
    },
    TOKEN_PLAIN.lower(): {"code": _PLAIN_CODE, "storage": {}},
    ADDRESS_EOA.lower(): {"code": "0x", "storage": {}},
}


def _rpc_handler(chain, node_index=0, with_tokens=False):
    gas, priority, block, nonce = CHAIN_FIXTURES[chain]
    # Cross-read nodes vary deterministically so the median is observable:
    # node 0 = base value, node 1 = +10%, node 2 = -10% (median = base).
    factor = (1.0, 1.1, 0.9)[node_index % 3]
    gas_here = int(gas * factor)

    def handler(method, data):
        try:
            req = json.loads(data.decode("utf-8")) if data else {}
        except ValueError:
            req = {}
        rpc_method = req.get("method")
        params = req.get("params") or []
        rid = req.get("id", 1)

        def ok(result):
            return 200, json.dumps({"jsonrpc": "2.0", "id": rid,
                                    "result": result}).encode()

        def err(code, message):
            body = {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": code, "message": message}}
            return 200, json.dumps(body).encode()

        if rpc_method == "eth_gasPrice":
            return ok(hex(gas_here))
        if rpc_method == "eth_maxPriorityFeePerGas":
            if priority is None:
                return err(-32601, "method not available on this chain fixture")
            return ok(hex(priority))
        if rpc_method == "eth_blockNumber":
            return ok(hex(block))
        if rpc_method == "eth_getTransactionCount":
            return ok(hex(nonce))
        if with_tokens and rpc_method == "eth_getCode":
            state = _TOKEN_STATE.get(str(params[0]).lower())
            return ok(state["code"] if state else "0x")
        if with_tokens and rpc_method == "eth_getStorageAt":
            state = _TOKEN_STATE.get(str(params[0]).lower())
            if state is None:
                return ok("0x" + "00" * 32)
            return ok(state["storage"].get(str(params[1]).lower(),
                                           "0x" + "00" * 32))
        if with_tokens and rpc_method == "eth_call":
            return ok("0x")
        return err(-32601, f"no fixture for method {rpc_method}")

    return handler


def _explorer_handler(address):
    def handler(method, data):
        if address.lower() == TOKEN_PLAIN.lower():
            body = {"status": "1",
                    "result": [{"ContractName": "FixturePlainToken",
                                "CompilerVersion": "v0.8.0"}]}
        else:
            body = {"status": "0", "result": []}
        return 200, json.dumps(body).encode()
    return handler


def build_mock_transport():
    """A MockTransport answering every fixture URL in this module."""
    routes = {
        MCP_FIXTURE_URL: _mcp_fixture,
        MCP_FIXTURE_ORIGIN + "/.well-known/oauth-authorization-server":
            (200, json.dumps(_OAUTH_METADATA).encode()),
        MCP_DOWN_URL: TransportError("connection refused (fixture)"),
        PAYWALL_URL: (402, json.dumps(_PAYWALL_BODY).encode()),
        OPEN_URL: (200, json.dumps({"data": "open"}).encode()),
    }
    for chain, nodes in config.CHAIN_RPC_NODES.items():
        for idx, url in enumerate(nodes):
            routes[url] = _rpc_handler(chain, node_index=idx,
                                       with_tokens=(chain == "base"))
    for address in (TOKEN_PROXY, TOKEN_PLAIN, ADDRESS_EOA):
        routes[config.EXPLORER_VERIFY_URL.format(address=address)] = \
            _explorer_handler(address)
    return MockTransport(routes)
