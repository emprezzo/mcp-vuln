"""FastAPI app that serves the same service two ways:

* MCP tools at /mcp (Streamable HTTP) for AI agents such as Copilot or Claude Code
* REST endpoints at /v1/... for scripts, CI jobs and dashboards
"""

import hmac
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__
from .config import Settings
from .db import Repository
from .github_client import GitHubAdvisoryClient, GitHubAPIError, RateLimitedError
from .models import (
    PACKAGE_PATTERN,
    VERSION_PATTERN,
    AdvisoryDetail,
    Dependency,
    DependencyReport,
    Ecosystem,
    PackageReport,
)
from .service import VulnerabilityService

# Every tool only reads data: agents can call them without a human approving each call.
READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=True)


def build_service(settings: Settings) -> VulnerabilityService:
    return VulnerabilityService(
        client=GitHubAdvisoryClient(token=settings.github_token),
        repo=Repository(settings.db_path),
        cache_ttl_hours=settings.cache_ttl_hours,
    )


def build_mcp(service: VulnerabilityService, settings: Settings) -> MCPServer:
    mcp = MCPServer(
        name="github-vulnerability-checker",
        version=__version__,
        instructions=(
            "Look up known security vulnerabilities for open-source packages using the "
            "GitHub Advisory Database. Use check_dependencies for a whole lockfile, "
            "check_package for one version, get_advisory for details on a GHSA or CVE ID."
        ),
    )

    async def guarded(coro):
        try:
            return await coro
        except RateLimitedError as exc:
            raise ToolError(f"{exc}. Set GITHUB_TOKEN for a higher limit.") from exc
        except (GitHubAPIError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations=READ_ONLY)
    async def check_package(
        ecosystem: Ecosystem,
        package: Annotated[str, Field(pattern=PACKAGE_PATTERN, description="e.g. 'requests'")],
        version: Annotated[str, Field(pattern=VERSION_PATTERN, description="e.g. '2.19.0'")],
    ) -> PackageReport:
        """Check one exact package version for known vulnerabilities.

        Returns each advisory with severity, CVE, the vulnerable range and the version
        that fixes it, plus the lowest upgrade that fixes everything (pip).
        """
        return await guarded(service.check_package(ecosystem, package, version))

    @mcp.tool(annotations=READ_ONLY)
    async def check_dependencies(
        ecosystem: Ecosystem,
        dependencies: Annotated[
            list[Dependency], Field(max_length=settings.max_batch, description="Pinned deps")
        ],
    ) -> DependencyReport:
        """Check a list of pinned dependencies (for example from requirements.txt or a
        lockfile). Results are sorted with the most severe first."""
        return await guarded(
            service.check_dependencies(ecosystem, dependencies, settings.max_batch)
        )

    @mcp.tool(annotations=READ_ONLY)
    async def get_advisory(
        advisory_id: Annotated[str, Field(description="GHSA ID or CVE ID")],
    ) -> AdvisoryDetail:
        """Get details for one advisory by GHSA ID (GHSA-xxxx-xxxx-xxxx) or CVE ID."""
        result = await guarded(service.get_advisory(advisory_id))
        if result is None:
            raise ToolError(f"No reviewed advisory found for {advisory_id}")
        return result

    return mcp


class ApiKeyMiddleware:
    """Pure ASGI middleware, so MCP's streaming responses pass through untouched."""

    def __init__(self, app, api_key: str | None):
        self.app = app
        self.api_key = api_key

    async def __call__(self, scope, receive, send):
        if self.api_key and scope["type"] == "http" and scope["path"] != "/health":
            auth = dict(scope["headers"]).get(b"authorization", b"").decode()
            if not hmac.compare_digest(auth, f"Bearer {self.api_key}"):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send({"type": "http.response.body", "body": b'{"detail":"Unauthorized"}'})
                return
        await self.app(scope, receive, send)


def create_app(
    settings: Settings | None = None, service: VulnerabilityService | None = None
) -> FastAPI:
    settings = settings or Settings.from_env()
    service = service or build_service(settings)
    mcp = build_mcp(service, settings)
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,  # no per-client session state, so it scales horizontally
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(settings.allowed_hosts),
            allowed_origins=[f"http://{h}" for h in settings.allowed_hosts]
            + [f"https://{h}" for h in settings.allowed_hosts],
        ),
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        async with mcp.session_manager.run():
            yield
        await service.client.aclose()
        service.repo.close()

    app = FastAPI(title="GitHub Vulnerability Checker", version=__version__, lifespan=lifespan)

    def http_error(exc: Exception) -> HTTPException:
        if isinstance(exc, RateLimitedError):
            return HTTPException(503, str(exc), headers={"Retry-After": "60"})
        if isinstance(exc, ValueError):
            return HTTPException(422, str(exc))
        return HTTPException(502, str(exc))

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/v1/check", response_model=PackageReport)
    async def rest_check(
        ecosystem: Ecosystem,
        package: Annotated[str, Query(pattern=PACKAGE_PATTERN)],
        version: Annotated[str, Query(pattern=VERSION_PATTERN)],
    ):
        try:
            return await service.check_package(ecosystem, package, version)
        except (GitHubAPIError, ValueError) as exc:
            raise http_error(exc) from exc

    @app.post("/v1/check-dependencies", response_model=DependencyReport)
    async def rest_check_dependencies(ecosystem: Ecosystem, dependencies: list[Dependency]):
        try:
            return await service.check_dependencies(ecosystem, dependencies, settings.max_batch)
        except (GitHubAPIError, ValueError) as exc:
            raise http_error(exc) from exc

    @app.get("/v1/advisories/{advisory_id}", response_model=AdvisoryDetail)
    async def rest_advisory(advisory_id: str):
        try:
            result = await service.get_advisory(advisory_id)
        except (GitHubAPIError, ValueError) as exc:
            raise http_error(exc) from exc
        if result is None:
            raise HTTPException(404, f"No reviewed advisory found for {advisory_id}")
        return result

    @app.get("/v1/reports/severity")
    async def rest_severity_report() -> list[dict]:
        return service.repo.severity_report()

    app.mount("/", mcp_app)  # last, so the /v1 routes above match first; serves /mcp
    app.add_middleware(ApiKeyMiddleware, api_key=settings.api_key)
    app.state.mcp = mcp
    return app
