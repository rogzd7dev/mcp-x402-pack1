#!/usr/bin/env bash
# Offline dual-mode demo for mcp-x402-pack1.
# Starts the loopback server with the deterministic mock transport,
# exercises MCP JSON-RPC (initialize / tools/list / tools/call) and the
# plain x402 HTTP routes (402 -> paid 200 -> replay 409, below-floor
# 400), then shuts the server down. No real network, no real payment.
set -u
cd "$(dirname "$0")"
PORT="${PORT:-8897}"
mkdir -p logs
python3 -m mcpx402.cli serve --mock --port "$PORT" > logs/demo_server.log 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null' EXIT
sleep 1
python3 - "$PORT" <<'PYEOF'
import json, sys, urllib.request, urllib.error
sys.path.insert(0, ".")
from mcpx402 import samples
from mcpx402.payment import make_mock_payment, resource_hash

port = sys.argv[1]
base = f"http://127.0.0.1:{port}"
PAYER = "0x1234567890AbcdEF1234567890aBcdef12345678"

def req(method, path, body=None, headers=None):
    r = urllib.request.Request(base + path, data=body, method=method,
                               headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())

def show(label, status, obj, *keys):
    picked = {k: obj.get(k) for k in keys if isinstance(obj, dict)}
    print(f"{label}: HTTP {status} {picked}")

s, r = req("GET", "/healthz"); show("GET /healthz", s, r, "ok")
s, r = req("GET", "/openapi.json")
print(f"GET /openapi.json: HTTP {s} paths={len(r['paths'])} "
      f"floor_rejections={len(r['x-price-floor-rejections'])}")

doc = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
s, r = req("POST", "/mcp", json.dumps(doc).encode())
show("MCP initialize", s, r["result"], "protocolVersion")

doc = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
s, r = req("POST", "/mcp", json.dumps(doc).encode())
names = [t["name"] for t in r["result"]["tools"]]
print(f"MCP tools/list: HTTP {s} tools={names}")

doc = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
       "params": {"name": "token_contract_readonly_screen",
                  "arguments": {"chain": "base",
                                "contract_address": samples.TOKEN_PROXY}}}
raw = json.dumps(doc).encode()
s, r = req("POST", "/mcp", raw)
show("MCP tools/call unpaid", s, r, "error")
hdr = make_mock_payment(PAYER, "demo-mcp-1", "0.005",
                        resource_hash("POST", "/mcp", raw))
s, r = req("POST", "/mcp", raw, {"X-Payment": hdr})
inner = json.loads(r["result"]["content"][0]["text"])
print(f"MCP tools/call paid: HTTP {s} isError={r['result']['isError']} "
      f"max_severity={inner['max_finding_severity']} "
      f"findings={len(inner['findings'])}")
s, r = req("POST", "/mcp", raw, {"X-Payment": hdr})
show("MCP tools/call replay", s, r, "error")

body = {"chain": "base", "contract_address": samples.TOKEN_PLAIN}
raw = json.dumps(body).encode()
s, r = req("POST", "/v1/token/screen", raw)
show("POST /v1/token/screen unpaid", s, r, "error")
hdr = make_mock_payment(PAYER, "demo-http-1", "0.005",
                        resource_hash("POST", "/v1/token/screen", raw))
s, r = req("POST", "/v1/token/screen", raw, {"X-Payment": hdr})
show("POST /v1/token/screen paid", s, r, "max_finding_severity", "billable")

body = {"payload_text": "{}"}
s, r = req("POST", "/v1/schema/repair", json.dumps(body).encode())
show("POST /v1/schema/repair (0.001 tier)", s, r, "error", "billable")

s, r = req("GET", "/stats")
show("GET /stats", s, r, "unique_payers", "total_deliveries")
PYEOF
DEMO_EXIT=$?
kill $SERVER_PID 2>/dev/null
trap - EXIT
echo "demo driver exit=$DEMO_EXIT"
exit $DEMO_EXIT
