"""Settings read from environment variables, so no secrets live in code."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    github_token: str | None
    db_path: str
    cache_ttl_hours: float
    api_key: str | None  # when set, HTTP callers must send "Authorization: Bearer <key>"
    max_batch: int = 50
    # Host headers the MCP endpoint accepts (DNS-rebinding protection). Add your domain
    # when deploying, e.g. "vuln-mcp.internal.example.com".
    allowed_hosts: tuple[str, ...] = ("127.0.0.1:*", "localhost:*", "[::1]:*")

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            github_token=os.getenv("GITHUB_TOKEN") or None,
            db_path=os.getenv("VULN_MCP_DB", "vuln_cache.db"),
            cache_ttl_hours=float(os.getenv("VULN_MCP_CACHE_TTL_HOURS", "6")),
            api_key=os.getenv("VULN_MCP_API_KEY") or None,
            allowed_hosts=tuple(
                h.strip()
                for h in os.getenv(
                    "VULN_MCP_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*,[::1]:*"
                ).split(",")
                if h.strip()
            ),
        )
