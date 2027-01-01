"""Business logic for the five Z4 dual-mode tools (S01-S05).

Every function is pure/offline-testable: network access goes through the
injected transport, everything else is local deterministic computation.
Each returns (http_status:int, payload:dict). The payload always carries
a `billable` flag: per the Z4 unified boundary, failed / timed-out /
invalid work is not billed.
"""
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from decimal import Decimal
from urllib.parse import urlparse

from . import config
from .transport import (TransportError, TransportTimeout, is_public_host,
                        strict_loads)


class ServiceError(Exception):
    def __init__(self, status, code, detail):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


class PriceBelowFloor(Exception):
    """A request selected a spec tier priced below the pack's hard floor
    (config.MIN_ROUTE_PRICE_USDC). Such tiers exist in ROUTE_TIERS (spec
    prices kept verbatim) but are refused at route registration, so they
    can never be served or charged."""

    def __init__(self, path, tier, price):
        super().__init__(f"{path} tier {tier} price {price} below floor "
                         f"{config.MIN_ROUTE_PRICE_USDC}")
        self.path = path
        self.tier = tier
        self.price = price


# ---------------------------------------------------------------------------
# Pricing (M22 convention): explicit integer `tier` wins; otherwise the
# tier is derived from the spec'd request flags.
# ---------------------------------------------------------------------------
def _tier_of(path, params):
    t = params.get("tier")
    if t is not None:
        if not isinstance(t, int) or isinstance(t, bool):
            raise ServiceError(400, "invalid_tier", "tier must be an integer")
        return t
    if path == "/v1/mcp/inspect":
        return 2 if params.get("schema_audit") else 1
    if path == "/v1/schema/repair":
        return 1
    if path == "/v1/x402/inspect":
        return 2 if params.get("receipt_text") else 1
    if path == "/v1/chain/gas-nonce":
        return 1
    if path == "/v1/token/screen":
        return 2 if params.get("include_calldata_decode") else 1
    raise ServiceError(404, "unknown_route", f"no service for {path}")


def price_for(path, params):
    tiers = config.ROUTE_TIERS[path]
    tier = _tier_of(path, params)
    if tier not in tiers:
        raise ServiceError(400, "invalid_tier",
                           f"tier {tier} not defined for {path}")
    price = tiers[tier]
    if Decimal(price) < config.MIN_ROUTE_PRICE_USDC:
        raise PriceBelowFloor(path, tier, price)
    return price


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def assert_public_url(url):
    """Literal-IP / known-hostname SSRF guard (pack1 convention; DNS
    resolution games are out of scope offline)."""
    try:
        parsed = urlparse(url if isinstance(url, str) else "")
        host = parsed.hostname
    except ValueError:
        host = None
    if not host or parsed.scheme not in ("http", "https"):
        raise ServiceError(400, "bad_url", "url must be an absolute http(s) URL")
    if not is_public_host(host):
        raise ServiceError(400, "ssrf_blocked",
                           f"host {host} is not a public target")
    return parsed


def _utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rpc(net, url, method, params, timeout=5):
    """One JSON-RPC call over the injected transport. Returns the result
    value; raises ServiceError on transport or RPC-level failure."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params}).encode()
    try:
        status, raw = net.fetch(url, method="POST", data=body,
                                timeout=timeout)
    except TransportTimeout:
        raise ServiceError(504, "upstream_timeout",
                           f"RPC call {method} timed out")
    except TransportError as e:
        raise ServiceError(502, "upstream_error",
                           f"RPC call {method} failed: {e}")
    if status != 200:
        raise ServiceError(502, "upstream_error",
                           f"RPC endpoint returned HTTP {status}")
    try:
        doc = strict_loads(raw.decode("utf-8"))
    except ValueError:
        raise ServiceError(502, "upstream_error", "RPC response not JSON")
    if not isinstance(doc, dict):
        raise ServiceError(502, "upstream_error", "RPC response not an object")
    error = doc.get("error")
    if error is not None:
        message = error.get("message", error) if isinstance(error, dict) else error
        raise ServiceError(502, "rpc_error", f"{method}: {message}")
    return doc.get("result")


def _rpc_hex(call, method, params):
    """A 0x-prefixed hex result as (text, int); anything else is an
    upstream error, never a value."""
    value = call(method, params)
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]*", value):
        raise ServiceError(502, "upstream_error", f"{method}: result is not hex")
    return value, int(value[2:] or "0", 16)


class ReadOnlyRpc:
    """S05 boundary enforcement: only the three Z4-permitted read-only
    methods can ever be issued through this wrapper."""

    def __init__(self, net, url):
        self.net = net
        self.url = url
        self.methods_used = []

    def call(self, method, params):
        if method not in config.READONLY_RPC_METHODS:
            raise ServiceError(500, "readonly_violation",
                               f"method {method} is outside the read-only set")
        self.methods_used.append(method)
        return _rpc(self.net, self.url, method, params)


# ---------------------------------------------------------------------------
# S01 -- mcp_endpoint_inspect  (POST /v1/mcp/inspect)
# ---------------------------------------------------------------------------
def svc_mcp_inspect(params, net):
    mcp_url = params.get("mcp_url")
    if not mcp_url or not isinstance(mcp_url, str):
        raise ServiceError(400, "missing_param", "mcp_url is required")
    transport_kind = params.get("transport", "streamable-http")
    if transport_kind not in ("streamable-http", "sse"):
        raise ServiceError(400, "invalid_param",
                           "transport must be streamable-http or sse")
    assert_public_url(mcp_url)
    check_oauth = bool(params.get("check_oauth_discovery"))
    schema_audit = bool(params.get("schema_audit"))

    result = {"ok": True, "reachable": False, "http_status": None,
              "latency_ms": None, "protocol_version": None,
              "oauth_metadata_valid": None, "tools_count": None,
              "schema_warnings": [], "checked_at": _utc_now_iso(),
              "billable": False}
    init_body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26",
                   "capabilities": {},
                   "clientInfo": {"name": "mcp-x402-pack1", "version": "0.1.0"}},
    }).encode()
    started = time.perf_counter()
    try:
        status, raw = net.fetch(mcp_url, method="POST", data=init_body,
                                timeout=10)
    except (TransportError, TransportTimeout):
        return 200, result  # unreachable: graceful diagnostic, not billed
    result["latency_ms"] = int(round((time.perf_counter() - started) * 1000))
    result["http_status"] = status
    if status != 200:
        return 200, result
    try:
        doc = strict_loads(raw.decode("utf-8"))
        protocol = doc.get("result", {}).get("protocolVersion")
    except (ValueError, AttributeError):
        return 200, result
    if not protocol:
        return 200, result
    result["reachable"] = True
    result["protocol_version"] = protocol
    result["billable"] = True

    if check_oauth:
        origin = f"{urlparse(mcp_url).scheme}://{urlparse(mcp_url).netloc}"
        result["oauth_metadata_valid"] = False
        try:
            ostatus, oraw = net.fetch(
                origin + "/.well-known/oauth-authorization-server",
                method="GET", timeout=5)
            if ostatus == 200:
                meta = strict_loads(oraw.decode("utf-8"))
                result["oauth_metadata_valid"] = isinstance(meta, dict) and bool(
                    meta.get("issuer")
                    and (meta.get("token_endpoint")
                         or meta.get("authorization_endpoint")))
        except (TransportError, TransportTimeout, ValueError):
            result["oauth_metadata_valid"] = False

    if schema_audit:
        list_body = json.dumps({"jsonrpc": "2.0", "id": 2,
                                "method": "tools/list",
                                "params": {}}).encode()
        try:
            lstatus, lraw = net.fetch(mcp_url, method="POST",
                                      data=list_body, timeout=10)
            tools = strict_loads(lraw.decode("utf-8"))["result"]["tools"] \
                if lstatus == 200 else None
        except (TransportError, TransportTimeout, ValueError, KeyError,
                TypeError):
            tools = None
        if not isinstance(tools, list):
            # The paid part of this call failed, so it is not billed.
            result["schema_warnings"] = ["tools/list gave no tool array"]
            result["billable"] = False
            return 200, result
        result["tools_count"] = len(tools)
        warnings = []
        for tool in tools:
            if not isinstance(tool, dict):
                warnings.append("tools/list entry is not an object")
                continue
            name = tool.get("name", "<unnamed>")
            if not tool.get("description"):
                warnings.append(f"tool '{name}' missing description")
            if not isinstance(tool.get("inputSchema"), dict):
                warnings.append(f"tool '{name}' missing inputSchema")
        result["schema_warnings"] = warnings
    return 200, result


# ---------------------------------------------------------------------------
# S02 -- schema_repair_readonly  (POST /v1/schema/repair)
# ---------------------------------------------------------------------------
_JSON_STRING = r'"(?:[^"\\]|\\.)*(?:"|\\?\Z)'


def _sub_outside_strings(pattern, repl, text):
    """re.sub that leaves double-quoted strings, even a cut-off one, alone."""
    return re.sub(f"{_JSON_STRING}|{pattern}",
                  lambda m: m[0] if m[0][0] == '"' else repl(m),
                  text, flags=re.DOTALL)


def _repair_json_text(text):
    changes = []
    try:
        strict_loads(text)
        return text, changes  # already valid: never altered
    except ValueError:
        pass
    out = text.strip()
    if out.startswith("```"):
        out = re.sub(r"^```[a-zA-Z]*\s*", "", out)
        out = re.sub(r"\s*```$", "", out)
        changes.append("stripped markdown code fence")
    fixed = _sub_outside_strings(r",\s*([}\]])", lambda m: m[1], out)
    if fixed != out:
        changes.append("removed trailing commas")
        out = fixed
    fixed = _sub_outside_strings(r"'([^'\\]*)'", lambda m: json.dumps(m[1]), out)
    if fixed != out:
        changes.append("converted single-quoted strings to double quotes")
        out = fixed
    fixed = _sub_outside_strings(r"([{,]\s*)([A-Za-z_][A-Za-z0-9_]*)\s*:",
                                 lambda m: f'{m[1]}"{m[2]}":', out)
    if fixed != out:
        changes.append("quoted unquoted object keys")
        out = fixed
    stack = []
    for ch in re.sub(_JSON_STRING, "", out, flags=re.DOTALL):
        if ch in "{[":
            stack.append(ch)
        elif ch in "}]" and stack:
            stack.pop()
    if stack:
        closers = "".join("}" if c == "{" else "]" for c in reversed(stack))
        out = out + closers
        changes.append("appended missing closing brackets")
    return out, changes


def svc_schema_repair(params, net):
    payload_text = params.get("payload_text")
    if not isinstance(payload_text, str) or not payload_text:
        raise ServiceError(400, "missing_param", "payload_text is required")
    mode = params.get("mode", "repair_json")
    if mode not in ("repair_json", "validate_tool_schema"):
        raise ServiceError(400, "invalid_param",
                           "mode must be repair_json or validate_tool_schema")
    if len(payload_text.encode("utf-8", "surrogatepass")) > config.MAX_BODY_BYTES:
        raise ServiceError(413, "payload_too_large", "payload_text over 1 MiB")

    if mode == "validate_tool_schema":
        errors = []
        try:
            doc = strict_loads(payload_text)
        except ValueError as e:
            return 200, {"ok": False, "repaired_text": payload_text,
                         "changes": [], "schema_errors": [f"invalid JSON: {e}"],
                         "unchanged": True, "billable": False}
        if not isinstance(doc, dict):
            errors.append("$: tool schema must be a JSON object")
        else:
            if not isinstance(doc.get("name"), str) or not doc.get("name"):
                errors.append("$.name: missing or not a non-empty string")
            if not isinstance(doc.get("description"), str) \
                    or not doc.get("description"):
                errors.append("$.description: missing or not a non-empty string")
            schema = doc.get("inputSchema")
            if not isinstance(schema, dict):
                errors.append("$.inputSchema: missing or not an object")
            elif schema.get("type") != "object":
                errors.append('$.inputSchema.type: must be "object"')
        return 200, {"ok": not errors, "repaired_text": payload_text,
                     "changes": [], "schema_errors": errors,
                     "unchanged": True, "billable": not errors}

    repaired, changes = _repair_json_text(payload_text)
    errors = []
    parsed = None
    try:
        parsed = strict_loads(repaired)
    except ValueError as e:
        errors.append(f"still invalid after repair: {e}")
    schema_text = params.get("schema_text")
    if parsed is not None and isinstance(schema_text, str) and schema_text:
        try:
            schema = strict_loads(schema_text)
        except ValueError:
            schema = None
            errors.append("schema_text is not valid JSON")
        if isinstance(schema, dict) and isinstance(parsed, dict):
            required = schema.get("required") or []
            if not isinstance(required, list):
                errors.append("schema_text: required is not an array")
                required = []
            for field in required:
                if field not in parsed:
                    errors.append(f"$.{field}: required field missing")
    ok = not errors
    return 200, {"ok": ok, "repaired_text": repaired, "changes": changes,
                 "schema_errors": errors,
                 "unchanged": repaired == payload_text,
                 "billable": ok}


# ---------------------------------------------------------------------------
# S03 -- x402_requirement_inspect  (POST /v1/x402/inspect)
# ---------------------------------------------------------------------------
_RECEIPT_FIELDS = ["transaction", "from", "to", "asset", "amount", "network"]
_PAYTO_RE = re.compile(r"0x[0-9a-fA-F]{40}")


def _parse_payment_required(status, body_text):
    doc = None
    if body_text:
        try:
            doc = strict_loads(body_text)
        except ValueError:
            doc = None
    accepts = []
    if isinstance(doc, dict):
        accepts = doc.get("accepts")
    if not isinstance(accepts, list) \
            or not all(isinstance(a, dict) for a in accepts):
        accepts = []
    first = accepts[0] if accepts else {}
    return {
        "http_status": status,
        "payment_required_present": bool(status == 402 and accepts),
        "accepts": accepts,
        "asset": first.get("asset"),
        "network": first.get("network"),
        "amount": first.get("maxAmountRequired"),
        "pay_to_format_ok": bool(_PAYTO_RE.fullmatch(str(first.get("payTo", "")))),
    }


def svc_x402_inspect(params, net):
    endpoint_url = params.get("endpoint_url")
    headers_text = params.get("payment_required_headers")
    receipt_text = params.get("receipt_text")
    if not endpoint_url and not headers_text:
        raise ServiceError(400, "missing_param",
                           "endpoint_url or payment_required_headers required")
    for name, value in (("payment_required_headers", headers_text),
                        ("receipt_text", receipt_text)):
        if value is not None and not isinstance(value, str):
            raise ServiceError(400, "invalid_param", f"{name} must be a string")
    warnings = []
    if endpoint_url:
        assert_public_url(endpoint_url)
        try:
            status, raw = net.fetch(endpoint_url, method="GET", timeout=10)
            body_text = raw.decode("utf-8", errors="replace")
        except TransportTimeout:
            raise ServiceError(504, "upstream_timeout", "endpoint timed out")
        except TransportError as e:
            raise ServiceError(502, "upstream_error", f"endpoint fetch failed: {e}")
        parsed = _parse_payment_required(status, body_text)
    else:
        headers_text = headers_text.replace("\r\n", "\n")
        lines = headers_text.splitlines()
        status = None
        for line in lines:
            m = re.match(r"HTTP/\S+\s+(\d{3})", line.strip())
            if m:
                status = int(m.group(1))
                break
        body_text = ""
        if "\n\n" in headers_text:
            body_text = headers_text.split("\n\n", 1)[1]
        elif headers_text.strip().startswith("{"):
            body_text = headers_text
            status = 402 if '"accepts"' in headers_text else status
        parsed = _parse_payment_required(status, body_text)
    if not parsed["payment_required_present"]:
        warnings.append("no x402 payment_required payload detected")
    if parsed["accepts"] and not parsed["pay_to_format_ok"]:
        warnings.append("payTo is missing or not a 0x address")
    receipt_fields = None
    if receipt_text is not None:
        receipt_fields = {}
        try:
            rdoc = strict_loads(receipt_text)
            if isinstance(rdoc, dict):
                receipt_fields = {f: f in rdoc for f in _RECEIPT_FIELDS}
            else:
                receipt_fields = {f: False for f in _RECEIPT_FIELDS}
        except ValueError:
            receipt_fields = {f: f in receipt_text
                              for f in _RECEIPT_FIELDS}
    return 200, {"ok": True, **parsed, "receipt_fields_present": receipt_fields,
                 "warnings": warnings, "billable": True}


# ---------------------------------------------------------------------------
# S04 -- chain_gas_nonce_read  (POST /v1/chain/gas-nonce)
# ---------------------------------------------------------------------------
def svc_chain_gas_nonce(params, net):
    chain = params.get("chain")
    if not isinstance(chain, str) or chain not in config.CHAIN_RPC_NODES:
        raise ServiceError(400, "invalid_param",
                           f"chain must be one of {sorted(config.CHAIN_RPC_NODES)}")
    include_nonce = bool(params.get("include_nonce"))
    address = params.get("address")
    if include_nonce and not address:
        raise ServiceError(400, "missing_param",
                           "address is required when include_nonce is true")
    if address and not _PAYTO_RE.fullmatch(str(address)):
        raise ServiceError(400, "invalid_param", "address is not a 0x address")
    cross_read = params.get("tier") == 2
    nodes = config.CHAIN_RPC_NODES[chain]
    use_nodes = nodes if cross_read else nodes[:1]
    warnings = []
    gas_values, priority_values = [], []
    block_number, nonce = None, None

    def read(url, method, args):
        return _rpc_hex(lambda m, p: _rpc(net, url, m, p), method, args)[1]

    for url in use_nodes:
        try:
            gas_values.append(read(url, "eth_gasPrice", []))
        except ServiceError:
            warnings.append(f"gas price unavailable from {url}")
            continue
        try:
            priority_values.append(
                read(url, "eth_maxPriorityFeePerGas", []))
        except ServiceError:
            warnings.append(f"priority fee unavailable from {url}")
        if block_number is None:
            try:
                block_number = read(url, "eth_blockNumber", [])
            except ServiceError:
                warnings.append(f"block number unavailable from {url}")
        if include_nonce and nonce is None:
            try:
                nonce = read(url, "eth_getTransactionCount",
                             [address, "latest"])
            except ServiceError:
                warnings.append(f"nonce unavailable from {url}")
    if not gas_values:
        raise ServiceError(502, "upstream_error",
                           "no RPC source returned a gas price")
    gas_values.sort()
    priority_values.sort()
    median = gas_values[len(gas_values) // 2]
    priority = (priority_values[len(priority_values) // 2]
                if priority_values else None)
    return 200, {"ok": True, "chain": chain, "gas_price": median,
                 "priority_fee": priority, "nonce": nonce,
                 "block_number": block_number,
                 "source_count": len(gas_values),
                 "checked_at": _utc_now_iso(), "warnings": warnings,
                 "billable": True}


# ---------------------------------------------------------------------------
# S05 -- token_contract_readonly_screen  (POST /v1/token/screen)
# ---------------------------------------------------------------------------
_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
_BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"

# Canonical 4-byte selectors (function signatures are public constants).
_SELECTOR_FINDINGS = {
    "40c10f19": ("mint(address,uint256)", "HIGH"),
    "8456cb59": ("pause()", "MEDIUM"),
    "3659cfe6": ("upgradeTo(address)", "HIGH"),
    "f2fde38b": ("transferOwnership(address)", "MEDIUM"),
}
_CALLDATA_FUNCS = {
    "a9059cbb": "transfer(address,uint256)",
    "095ea7b3": "approve(address,uint256)",
    "40c10f19": "mint(address,uint256)",
    "8456cb59": "pause()",
    "3659cfe6": "upgradeTo(address)",
}
_SEVERITY_ORDER = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def svc_token_screen(params, net):
    chain = params.get("chain", "base")
    if not isinstance(chain, str) or chain not in config.CHAIN_RPC_NODES:
        raise ServiceError(400, "invalid_param",
                           f"chain must be one of {sorted(config.CHAIN_RPC_NODES)}")
    address = params.get("contract_address")
    if not address or not _PAYTO_RE.fullmatch(str(address)):
        raise ServiceError(400, "invalid_param",
                           "contract_address must be a 0x address")
    rpc = ReadOnlyRpc(net, config.CHAIN_RPC_NODES[chain][0])
    code = _rpc_hex(rpc.call, "eth_getCode", [address, "latest"])[0]
    if code == "0x":
        # Z4 S05: an address with no bytecode gets an error explanation,
        # never a risk conclusion -- and it is not billed.
        raise ServiceError(400, "no_code",
                           "address has no contract bytecode (EOA or empty); "
                           "no risk conclusion is produced")
    findings = []
    if len(code) % 2:
        raise ServiceError(502, "upstream_error", "eth_getCode: odd-length hex")
    code_bytes = bytes.fromhex(code[2:])
    for slot, label, severity in (
            (_IMPL_SLOT, "EIP-1967 implementation slot", "HIGH"),
            (_ADMIN_SLOT, "EIP-1967 admin slot", "MEDIUM"),
            (_BEACON_SLOT, "EIP-1967 beacon slot", "MEDIUM")):
        value, number = _rpc_hex(rpc.call, "eth_getStorageAt",
                                 [address, slot, "latest"])
        if number:
            findings.append({
                "severity": severity,
                "evidence": f"{label} is set to {value}",
                "slot": slot})
    for selector, (signature, severity) in _SELECTOR_FINDINGS.items():
        idx = code_bytes.find(bytes.fromhex(selector))
        if idx >= 0:
            findings.append({
                "severity": severity,
                "evidence": f"bytecode contains {signature} selector "
                            f"at byte offset {idx}",
                "selector": "0x" + selector})
    # Verified-source fixture check (offline stand-in for an explorer).
    unverified = None  # not checked
    try:
        vstatus, vraw = net.fetch(
            config.EXPLORER_VERIFY_URL.format(address=address),
            method="GET", timeout=5)
        if vstatus == 200:
            vdoc = strict_loads(vraw.decode("utf-8"))
            unverified = not (vdoc.get("status") == "1" and vdoc.get("result"))
    except (TransportError, TransportTimeout, ValueError, AttributeError):
        pass
    if unverified:
        findings.append({
            "severity": "LOW",
            "evidence": "no verified source found in the verification "
                        "registry fixture",
            "selector": None})
    result = {"ok": True, "findings": findings,
              "max_finding_severity": max(
                  (f["severity"] for f in findings),
                  key=_SEVERITY_ORDER.index, default="NONE"),
              "unverified": unverified,
              "limitations": [
                  "bytecode and storage-slot screen only; no source audit",
                  "only eth_getCode, eth_getStorageAt and eth_call are used"],
              "billable": True}
    if unverified is None:
        result["limitations"].append(
            "source verification could not be checked")
    if params.get("include_calldata_decode"):
        calldata = params.get("calldata")
        if isinstance(calldata, str) \
                and re.fullmatch(r"0x[0-9a-fA-F]{8,}", calldata):
            selector = calldata[2:10].lower()
            func = _CALLDATA_FUNCS.get(selector, "unknown")
            decode = {"selector": "0x" + selector, "function": func}
            if selector == "095ea7b3" and len(calldata) >= 138:
                amount = int(calldata[74:138], 16)
                decode["spender"] = "0x" + calldata[34:74]
                decode["amount"] = str(amount)
                if amount >= 2 ** 255:
                    findings.append({
                        "severity": "HIGH",
                        "evidence": "approve calldata grants an "
                                    "effectively unlimited allowance",
                        "selector": "0x095ea7b3"})
                    result["max_finding_severity"] = max(
                        (f["severity"] for f in findings),
                        key=_SEVERITY_ORDER.index)
            result["calldata_decode"] = decode
        else:
            result["calldata_decode"] = None
            result["limitations"].append(
                "include_calldata_decode set but no valid calldata supplied")
    return 200, result


SERVICES = {
    "/v1/mcp/inspect": svc_mcp_inspect,
    "/v1/schema/repair": svc_schema_repair,
    "/v1/x402/inspect": svc_x402_inspect,
    "/v1/chain/gas-nonce": svc_chain_gas_nonce,
    "/v1/token/screen": svc_token_screen,
}
