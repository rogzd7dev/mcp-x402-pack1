"""Static configuration for the mcp-x402-pack1 prototype (Z4 S01-S05).

Guardian rule 5 (zero-private-key server): this module holds ONLY public
values -- the receiving address placeholder, the asset contract address
(a public on-chain constant), public RPC endpoint URLs and route prices
taken verbatim from the Z4 spec. No secret material of any kind exists
anywhere in this codebase.
"""
import os
from decimal import Decimal

# Public receiving address placeholder. In production this would come from
# the X402_PAY_TO environment variable (a public address, read-only).
PAY_TO = os.environ.get("X402_PAY_TO", "PLACEHOLDER_PAY_TO")

NETWORK = "eip155:8453"  # Base mainnet, per U4 facilitator matrix
ASSET_USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"  # public constant
ASSET_SYMBOL = "USDC"
SCHEME = "exact"
X402_VERSION = 1

MAX_BODY_BYTES = 1_048_576  # 1 MiB hard cap (inherited from pack1)
MAX_TIMEOUT_SECONDS = 30

# Hard route-price floor (wave-9 construction order, same as M22): every
# paid route tier must be priced at or above 0.005 USDC. Registration of
# a cheaper tier fails closed -- see server.RouteRegistry. Spec prices
# below the floor are kept verbatim in ROUTE_TIERS (never silently
# raised); the registry simply refuses to serve them.
MIN_ROUTE_PRICE_USDC = Decimal("0.005")

# Payers excluded from demand statistics (Guardian rule 6).
TEST_PAYERS = {
    "0x000000000000000000000000000000000000dEaD",
    "MOCK-TEST-PAYER",
}

# Route price table (USDC decimal strings, verbatim from the Z4 spec
# sections S01-S05). Tier selection: an explicit integer `tier` request
# field wins; otherwise the tier is derived from the spec'd request
# flags (see services.price_for). Z4 does not name a tier selector
# field; the explicit `tier` field follows the M22 convention.
ROUTE_TIERS = {
    "/v1/mcp/inspect": {1: "0.002", 2: "0.005"},        # S01
    "/v1/schema/repair": {1: "0.001"},                  # S02
    "/v1/x402/inspect": {1: "0.002", 2: "0.005"},       # S03
    "/v1/chain/gas-nonce": {1: "0.001", 2: "0.002"},    # S04
    "/v1/token/screen": {1: "0.005", 2: "0.01"},        # S05
}

ROUTE_SPEC_IDS = {
    "/v1/mcp/inspect": "S01 mcp_endpoint_inspect",
    "/v1/schema/repair": "S02 schema_repair_readonly",
    "/v1/x402/inspect": "S03 x402_requirement_inspect",
    "/v1/chain/gas-nonce": "S04 chain_gas_nonce_read",
    "/v1/token/screen": "S05 token_contract_readonly_screen",
}

ROUTE_METHODS = {path: "POST" for path in ROUTE_TIERS}

# MCP tool name -> x402 route path (the dual-mode binding).
TOOL_ROUTES = {
    "mcp_endpoint_inspect": "/v1/mcp/inspect",
    "schema_repair_readonly": "/v1/schema/repair",
    "x402_requirement_inspect": "/v1/x402/inspect",
    "chain_gas_nonce_read": "/v1/chain/gas-nonce",
    "token_contract_readonly_screen": "/v1/token/screen",
}

# Public read-only RPC endpoints (no keys). Offline, the mock transport
# answers these URLs from deterministic fixtures; the live transport
# only ever issues read-only JSON-RPC calls to them.
CHAIN_RPC_NODES = {
    "ethereum": ["https://ethereum-rpc.publicnode.com",
                 "https://eth.llamarpc.com",
                 "https://cloudflare-eth.com"],
    "base": ["https://mainnet.base.org",
             "https://base.llamarpc.com",
             "https://base-rpc.publicnode.com"],
    "arbitrum": ["https://arb1.arbitrum.io/rpc",
                 "https://arbitrum.llamarpc.com",
                 "https://arbitrum-rpc.publicnode.com"],
    "bsc": ["https://bsc-dataseed.bnbchain.org",
            "https://bsc.llamarpc.com",
            "https://bsc-rpc.publicnode.com"],
    "polygon": ["https://polygon-bor-rpc.publicnode.com",
                "https://polygon.llamarpc.com",
                "https://polygon-rpc.com"],
}
CHAIN_IDS = {"ethereum": 1, "base": 8453, "arbitrum": 42161, "bsc": 56,
             "polygon": 137}

# S05 verified-source fixture endpoint (offline stand-in for an explorer
# API; the mock transport answers it from samples).
EXPLORER_VERIFY_URL = "https://explorer-fixture.example/verified/{address}"

# The only JSON-RPC methods the S05 screen may ever issue (Z4 S05
# read-only boundary). Enforced by services.ReadOnlyRpc.
READONLY_RPC_METHODS = {"eth_getCode", "eth_getStorageAt", "eth_call"}
