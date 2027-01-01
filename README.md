# mcp-x402-pack1

Five read-only tools served in two modes at once — MCP JSON-RPC and
x402 paid HTTP — sharing one business layer and one anti-replay
payment pipeline. Pure Python standard library, loopback bind only,
deterministic mock payment verification. No private keys, no signing
code paths, no real payments. With `--mock` the server is fully offline;
without it, the tools read the public URLs and RPC nodes a request names.

Listed on Glama: https://glama.ai/mcp/servers/rogzd7dev/mcp-x402-pack1

## Tools

| Spec | MCP tool | x402 route | Price tiers (USDC) |
|---|---|---|---|
| S01 | `mcp_endpoint_inspect` | `POST /v1/mcp/inspect` | 0.002 connectivity check (below floor, refused) / 0.005 full schema audit |
| S02 | `schema_repair_readonly` | `POST /v1/schema/repair` | 0.001 (below floor, route refused) |
| S03 | `x402_requirement_inspect` | `POST /v1/x402/inspect` | 0.002 protocol check (below floor, refused) / 0.005 receipt verification |
| S04 | `chain_gas_nonce_read` | `POST /v1/chain/gas-nonce` | 0.001 and 0.002 (both below floor, route refused) |
| S05 | `token_contract_readonly_screen` | `POST /v1/token/screen` | 0.005 single contract / 0.01 with calldata decode |

Tier selection: an explicit integer `tier` request field wins;
otherwise the tier is derived from the request flags (S01
`schema_audit`, S03 `receipt_text`, S05 `include_calldata_decode`
select tier 2). Spec prices are kept verbatim and never silently
raised.

## Price floor (fail-closed)

Every paid tier must be priced at or above 0.005 USDC. Tiers below the
floor are refused at route registration (recorded in the registry's
rejection list and in `GET /openapi.json` under
`x-price-floor-rejections`); a request selecting one gets
`400 tier_price_below_floor` and is never charged. Below-floor spec
tiers: S01 tier 1 (0.002), S02 tier 1 (0.001), S03 tier 1 (0.002),
S04 tiers 1-2 (0.001 / 0.002). S02 and S04 have no tier at or above the
floor, so `tools/list` shows them but every call to them is refused. The
pages in `site/` are drafts of a planned hosted version and quote 0.005 USDC
for these tiers; this package does not charge that.

## Dual-mode usage

MCP mode — `POST /mcp` with JSON-RPC 2.0:

- `initialize` and `tools/list` are free.
- `tools/call` is paid: send the mock `X-Payment` header bound to the
  exact request body. Payment-layer outcomes return x402-style HTTP
  responses (402 / 409 replay / 429 / 400 below-floor); protocol
  problems return JSON-RPC errors (-32700, -32600, -32601, -32602).
  Business errors return a `tools/call` result with `isError: true`.

x402 mode — `POST` the matching `/v1/...` route. Without a payment
header you get a static `402 payment_required` payload and no upstream
work happens at all; with a valid mock payment you get the result;
replaying the same (payer, nonce) gets `409 replay_detected`.

Anti-replay (Guardian rules): atomic (payer, nonce) claim in SQLite,
settle recorded after the work succeeds and before delivery, four-element credential binding
(payTo / amount / asset+network / resource hash), per-IP rate limiting
first, zero-private-key architecture, and demand statistics at
`GET /stats` with test payers filtered. Failed or invalid work is
never billed or settled, but it uses up its nonce, so a retry needs a new
one. The ledger lives in memory: a restart forgets used nonces.

Targets named in a request must be public: internal hostnames and every
spelling of a non-public IP address are refused, and the live transport
also checks what the host resolves to and where it redirects. It connects
with a second lookup, so a DNS server that changes its answer in between is
not covered. S01 reads plain JSON answers only; a live MCP server that
answers with an event stream or needs a session id is not reported as
reachable or fully audited.

S05 uses only `eth_getCode`, `eth_getStorageAt` and `eth_call`
(enforced by a whitelist wrapper). An address with no bytecode returns
a `no_code` error and no risk conclusion. Source verification is answered
by an offline fixture; a live run reports it as not checked
(`unverified: null`).

## Run

```sh
python3 -m mcpx402.cli serve --mock --port 8897   # offline fixtures
bash demo_dual_mode.sh                            # scripted dual-mode demo
```

## Tests

```sh
env -i /usr/bin/python3 -m unittest discover -s tests   # 102 tests
```

All tests and the demo run fully offline against the deterministic
fixtures in `mcpx402/samples.py`.

## License

MIT License

## Links & Contact

- **Hosted Cloud Actors (Apify Store)**: https://apify.com/bespoken
- **Updates & Direct Contact (X)**: https://x.com/amberintel
- **GitHub Profile**: https://github.com/rogzd7dev
