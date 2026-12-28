"""HTTP layer (stdlib http.server only, loopback bind) + route registry.

Dual-mode: the same five Z4 tools are served over plain x402 HTTP
routes (POST /v1/...) and over MCP JSON-RPC (POST /mcp, see mcp.py).
Both modes share one paid-request pipeline and one Guardian rule set:

  1. rate limit first (rule 4) -- cheapest possible rejection;
  2. unpaid requests get a static 402 payload and NEVER reach business
     code or any upstream call (rule 4 cost isolation);
  3. mock verification incl. four-element binding (rule 3);
  4. atomic claim on (payer, nonce) -- replay loses here (rule 1);
  5. mock settle is recorded BEFORE the business result is delivered
     (rule 2, settle-before-deliver);
  6. delivery is marked with its billable flag; failed work is not
     billed (Z4 unified boundary).

Route registration enforces the pack's hard price floor: any spec tier
priced below config.MIN_ROUTE_PRICE_USDC (0.005 USDC) is refused at
registration time (fail-closed) and recorded; the spec price itself is
never silently raised. A request that selects a refused tier gets a
deterministic 400 `tier_price_below_floor` before any payment work.
"""
import json
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config, mcp
from .antireplay import ClaimStore, RateLimiter
from .payment import PaymentError, RecordingMockVerifier, parse_payment_header
from .services import SERVICES, PriceBelowFloor, ServiceError, price_for
from .transport import UrllibTransport


class PriceFloorError(ValueError):
    """A route tier priced below the hard floor cannot be registered."""


class RouteRegistry:
    """Fail-closed registry of payable route tiers (M22 pattern)."""

    def __init__(self, floor=None):
        self.floor = floor if floor is not None else config.MIN_ROUTE_PRICE_USDC
        self.routes = {}
        self.rejected = []

    def register(self, method, path, tier, price):
        if Decimal(str(price)) < self.floor:
            raise PriceFloorError(
                f"{path} tier {tier}: price {price} below floor {self.floor}")
        entry = self.routes.setdefault(path, {"method": method, "tiers": {}})
        if entry["method"] != method:
            raise ValueError(f"method conflict for {path}")
        entry["tiers"][int(tier)] = str(price)
        return entry

    def is_registered(self, path, tier):
        return tier in self.routes.get(path, {}).get("tiers", {})

    @classmethod
    def build_default(cls):
        reg = cls()
        for path, tiers in config.ROUTE_TIERS.items():
            for tier, price in tiers.items():
                try:
                    reg.register(config.ROUTE_METHODS[path], path, tier, price)
                except PriceFloorError:
                    reg.rejected.append(
                        {"path": path, "tier": tier, "price": price,
                         "floor": str(reg.floor)})
        return reg


REGISTRY = RouteRegistry.build_default()


def _fmt_price(price):
    return format(Decimal(str(price)).normalize(), "f")


def payment_required_payload(path, price):
    return {
        "x402Version": config.X402_VERSION,
        "error": "payment_required",
        "accepts": [{
            "scheme": config.SCHEME,
            "network": config.NETWORK,
            "maxAmountRequired": _fmt_price(price),
            "resource": path,
            "description": f"mcp-x402-pack1 paid endpoint {path}",
            "mimeType": "application/json",
            "payTo": config.PAY_TO,
            "maxTimeoutSeconds": config.MAX_TIMEOUT_SECONDS,
            "asset": config.ASSET_USDC_BASE,
            "extra": {"assetSymbol": config.ASSET_SYMBOL},
        }],
    }


def openapi_doc(registry=None):
    registry = registry if registry is not None else REGISTRY
    paths = {}
    for path in config.ROUTE_TIERS:
        method = config.ROUTE_METHODS[path].lower()
        paths[path] = {method: {
            "summary": f"paid endpoint {path} "
                       f"({config.ROUTE_SPEC_IDS.get(path, '')})",
            "parameters": [{"name": "X-Payment", "in": "header",
                            "required": True,
                            "schema": {"type": "string"}}],
            "responses": {"200": {"description": "result"},
                          "402": {"description": "payment required"}}}}
    paths["/mcp"] = {"post": {
        "summary": "MCP JSON-RPC dual-mode endpoint "
                   "(initialize / tools/list free, tools/call paid)",
        "responses": {"200": {"description": "JSON-RPC response"},
                      "402": {"description": "payment required"}}}}
    paths["/healthz"] = {"get": {"summary": "health check",
                                 "responses": {"200": {"description": "ok"}}}}
    return {"openapi": "3.1.0",
            "info": {"title": "mcp-x402-pack1", "version": "0.1.0"},
            "paths": paths,
            "x-price-floor": str(registry.floor),
            "x-price-floor-rejections": registry.rejected}


class Pack:
    """One pack instance: verifier + claim store + limiter + transport."""

    def __init__(self, transport=None, claim_store=None, limiter=None,
                 verifier=None, registry=None):
        self.transport = transport if transport is not None else UrllibTransport()
        self.claims = claim_store if claim_store is not None else ClaimStore()
        self.limiter = limiter if limiter is not None else RateLimiter()
        self.verifier = verifier if verifier is not None else RecordingMockVerifier()
        self.registry = registry if registry is not None else REGISTRY

    def handle_paid(self, method, path, params, bind_bytes, headers,
                    client_ip, price_path=None):
        """The shared paid-request pipeline. `path` is the transport
        path the payment credential binds to; `price_path` (MCP mode)
        is the Z4 route whose price table applies."""
        price_route = price_path or path
        if not self.limiter.allow(client_ip):
            return 429, {"ok": False, "error": "rate_limited",
                         "billable": False}
        if not isinstance(params, dict):
            return 400, {"ok": False, "error": "invalid_params",
                         "billable": False}
        try:
            price = price_for(price_route, params)
        except PriceBelowFloor as e:
            return 400, {"ok": False, "error": "tier_price_below_floor",
                         "detail": f"spec price {e.price} USDC for tier "
                                   f"{e.tier} is below the pack floor "
                                   f"{config.MIN_ROUTE_PRICE_USDC} USDC; "
                                   f"route tier not registered",
                         "billable": False}
        except ServiceError as e:
            return e.status, {"ok": False, "error": e.code,
                              "detail": e.detail, "billable": False}
        header = headers.get("X-Payment") or headers.get("x-payment")
        if not header:
            return 402, payment_required_payload(path, price)
        try:
            payload = parse_payment_header(header)
            self.verifier.verify(payload, method, path, bind_bytes, price)
        except PaymentError as e:
            return 402, {"ok": False, "error": e.code, "detail": e.detail,
                         "billable": False}
        payer, nonce = payload["payer"], payload["nonce"]
        if not self.claims.claim(payer, nonce, payload["validBefore"],
                                  price_route):
            return 409, {"ok": False, "error": "replay_detected",
                         "detail": "(payer, nonce) already claimed",
                         "billable": False}
        self.claims.mark_settled(payer, nonce)
        service = SERVICES[price_route]
        try:
            status, result = service(params, self.transport)
        except ServiceError as e:
            result = {"ok": False, "error": e.code, "detail": e.detail,
                      "billable": False}
            status = e.status
        except Exception as e:  # business failure: never billed
            status, result = 500, {"ok": False, "error": "internal_error",
                                   "detail": str(e), "billable": False}
        billable = bool(result.get("billable")) and status == 200
        result["billable"] = billable
        result.setdefault("payment", {"payer": payer, "nonce": nonce,
                                      "amount": payload["amount"],
                                      "settled": True})
        self.claims.mark_delivered(payer, nonce, billable)
        return status, result


def make_handler(pack):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, status, obj):
            if obj is None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            raw = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > config.MAX_BODY_BYTES:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                return None
            return self.rfile.read(length) if length else b""

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                self._send(200, {"ok": True})
            elif path == "/openapi.json":
                self._send(200, openapi_doc(pack.registry))
            elif path == "/stats":
                self._send(200, {"ok": True, **pack.claims.payer_stats()})
            else:
                self._send(404, {"ok": False, "error": "not_found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if path != "/mcp" and path not in SERVICES:
                self._send(404, {"ok": False, "error": "not_found"})
                return
            body_bytes = self._read_body()
            if body_bytes is None:
                self._send(413, {"ok": False, "error": "payload_too_large",
                                 "billable": False})
                return
            headers = {k: v for k, v in self.headers.items()}
            if path == "/mcp":
                status, obj = mcp.handle_jsonrpc(
                    pack, body_bytes, headers, self.client_address[0])
                self._send(status, obj)
                return
            try:
                params = json.loads(body_bytes.decode("utf-8")) \
                    if body_bytes else {}
            except (ValueError, UnicodeDecodeError):
                self._send(400, {"ok": False, "error": "invalid_json",
                                 "billable": False})
                return
            status, obj = pack.handle_paid("POST", path, params, body_bytes,
                                           headers, self.client_address[0])
            self._send(status, obj)

    return Handler


def create_server(host="127.0.0.1", port=8897, pack=None):
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("prototype servers bind to loopback only")
    pack = pack if pack is not None else Pack()
    return ThreadingHTTPServer((host, port), make_handler(pack))
