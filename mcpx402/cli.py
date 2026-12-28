"""Command-line entry point.

  python3 -m mcpx402.cli serve [--mock] [--port 8897]

--mock answers every upstream from the deterministic fixtures in
samples.py (fully offline). Without --mock the live urllib transport
is used, still loopback-bound and read-only. The server never holds a
key and never signs anything (Guardian rule 5).
"""
import argparse

from .samples import build_mock_transport
from .server import Pack, create_server


def main(argv=None):
    parser = argparse.ArgumentParser(prog="mcpx402")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--mock", action="store_true",
                       help="use deterministic offline fixtures")
    serve.add_argument("--port", type=int, default=8897)
    args = parser.parse_args(argv)
    if args.command == "serve":
        pack = Pack(transport=build_mock_transport()) if args.mock else Pack()
        server = create_server(port=args.port, pack=pack)
        print(f"mcp-x402-pack1 listening on 127.0.0.1:{args.port} "
              f"({'mock' if args.mock else 'live'} transport)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
