"""Entry point.

vuln-mcp --stdio          # local MCP server for VS Code Copilot / Claude Code
vuln-mcp --port 8000      # HTTP: MCP at /mcp, REST at /v1, docs at /docs
"""

import argparse

import uvicorn

from .config import Settings
from .server import build_mcp, build_service, create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="GitHub Advisory Database MCP server")
    parser.add_argument("--stdio", action="store_true", help="run as a local stdio MCP server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    settings = Settings.from_env()
    if args.stdio:
        build_mcp(build_service(settings), settings).run("stdio")
    else:
        uvicorn.run(create_app(settings), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
