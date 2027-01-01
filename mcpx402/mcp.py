"""MCP mode: JSON-RPC 2.0 front-end for the same five tools.

One HTTP endpoint (POST /mcp) speaks MCP-style JSON-RPC:
  initialize  -> protocol handshake (free)
  tools/list  -> the five Z4 tool definitions (free)
  tools/call  -> a PAID call: it flows through exactly the same x402
                 Guardian pipeline as the plain HTTP routes (rate limit,
                 four-element mock verification, atomic claim, settle
                 before deliver). Payment-layer failures therefore come
                 back as the x402 HTTP responses (402 / 409 / 429 /
                 400-below-floor); JSON-RPC error objects are used for
                 protocol-level problems only (-32700/-32600/-32601/
                 -32602), per the JSON-RPC 2.0 specification.
"""
import json

from . import config
from .services import SERVICES
from .transport import strict_loads

PROTOCOL_VERSION = "2025-03-26"

TOOL_DEFS = [
    {
        "name": "mcp_endpoint_inspect",
        "description": "Read-only connectivity, OAuth discovery and "
                       "tool-schema inspection of a public MCP endpoint.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mcp_url": {"type": "string"},
                "transport": {"type": "string",
                              "enum": ["streamable-http", "sse"]},
                "check_oauth_discovery": {"type": "boolean"},
                "schema_audit": {"type": "boolean"},
                "tier": {"type": "integer"},
            },
            "required": ["mcp_url"],
        },
    },
    {
        "name": "schema_repair_readonly",
        "description": "Repair malformed JSON text or validate a tool "
                       "schema, using only the submitted text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_text": {"type": "string"},
                "schema_text": {"type": "string"},
                "mode": {"type": "string",
                         "enum": ["repair_json", "validate_tool_schema"]},
                "tier": {"type": "integer"},
            },
            "required": ["payload_text"],
        },
    },
    {
        "name": "x402_requirement_inspect",
        "description": "Read-only diagnosis of an x402 payment_required "
                       "response and optional settlement receipt fields.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "endpoint_url": {"type": "string"},
                "payment_required_headers": {"type": "string"},
                "receipt_text": {"type": "string"},
                "tier": {"type": "integer"},
            },
        },
    },
    {
        "name": "chain_gas_nonce_read",
        "description": "Read-only gas price, priority fee, block number "
                       "and optional nonce lookup from public chain RPCs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "chain": {"type": "string",
                          "enum": sorted(config.CHAIN_RPC_NODES)},
                "address": {"type": "string"},
                "include_nonce": {"type": "boolean"},
                "tier": {"type": "integer"},
            },
            "required": ["chain"],
        },
    },
    {
        "name": "token_contract_readonly_screen",
        "description": "Read-only token contract risk screen using only "
                       "eth_getCode, eth_getStorageAt and eth_call.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "chain": {"type": "string",
                          "enum": sorted(config.CHAIN_RPC_NODES)},
                "contract_address": {"type": "string"},
                "include_calldata_decode": {"type": "boolean"},
                "calldata": {"type": "string"},
                "tier": {"type": "integer"},
            },
            "required": ["contract_address"],
        },
    },
]

TOOL_MAP = {t["name"]: t for t in TOOL_DEFS}


def _error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": code, "message": message}}


def _result(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def handle_jsonrpc(pack, body_bytes, headers, client_ip):
    """Returns (http_status, response_dict_or_None). A None response
    means 'no body' (notifications)."""
    try:
        doc = strict_loads(body_bytes.decode("utf-8")) if body_bytes else None
    except ValueError:
        return 400, _error(None, -32700, "parse error")
    if not isinstance(doc, dict) or doc.get("jsonrpc") != "2.0" \
            or not isinstance(doc.get("method"), str):
        rid = doc.get("id") if isinstance(doc, dict) else None
        return 400, _error(rid, -32600, "invalid request")
    method = doc["method"]
    rid = doc.get("id")
    if rid is None and method.startswith("notifications/"):
        return 202, None
    if method == "initialize":
        return 200, _result(rid, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mcp-x402-pack1", "version": "0.1.0"}})
    if method == "tools/list":
        return 200, _result(rid, {"tools": TOOL_DEFS})
    if method == "tools/call":
        params = doc.get("params")
        if not isinstance(params, dict) or not isinstance(
                params.get("name"), str):
            return 200, _error(rid, -32602,
                               "params.name (tool name) is required")
        name = params["name"]
        if name not in TOOL_MAP:
            return 200, _error(rid, -32602, f"unknown tool: {name}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return 200, _error(rid, -32602, "params.arguments must be an object")
        route = config.TOOL_ROUTES[name]
        status, payload = pack.handle_paid(
            "POST", "/mcp", arguments, body_bytes, headers, client_ip,
            price_path=route)
        if status in (402, 409, 429) or (
                status == 400 and payload.get("error")
                in ("tier_price_below_floor", "invalid_tier")):
            # Payment-layer outcome: x402-style HTTP response, verbatim.
            return status, payload
        is_error = status != 200
        return 200, _result(rid, {
            "content": [{"type": "text", "text": json.dumps(payload)}],
            "structuredContent": payload,
            "isError": is_error})
    return 200, _error(rid, -32601, f"method not found: {method}")
