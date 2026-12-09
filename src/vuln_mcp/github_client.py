"""Async client for the GitHub Advisory Database REST API (global security advisories).

Docs: https://docs.github.com/en/rest/security-advisories/global-advisories
"""

from typing import Any

import httpx

GITHUB_API = "https://api.github.com"


class GitHubAPIError(Exception):
    """GitHub returned an error we cannot recover from."""


class RateLimitedError(GitHubAPIError):
    """GitHub rate limit hit. Unauthenticated: 60 requests/hour; with a token: 5,000."""

    def __init__(self, reset_epoch: str | None):
        self.reset_epoch = reset_epoch
        super().__init__(f"GitHub API rate limit exceeded (resets at epoch {reset_epoch})")


class GitHubAdvisoryClient:
    def __init__(
        self,
        token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
    ):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "vuln-mcp",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.AsyncClient(
            base_url=GITHUB_API, headers=headers, timeout=timeout, transport=transport
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def list_advisories(
        self, params: dict[str, str], max_pages: int = 5
    ) -> list[dict[str, Any]]:
        """GET /advisories with cursor pagination through the Link header."""
        results: list[dict[str, Any]] = []
        url: str = "/advisories"
        query: dict[str, Any] | None = {"per_page": 100, **params}
        for _ in range(max_pages):
            response = await self._client.get(url, params=query)
            self._raise_for_status(response)
            results.extend(response.json())
            next_url = response.links.get("next", {}).get("url")
            if not next_url:
                break
            url, query = next_url, None  # the next URL already carries the query string
        return results

    async def get_advisory(self, ghsa_id: str) -> dict[str, Any] | None:
        response = await self._client.get(f"/advisories/{ghsa_id}")
        if response.status_code == 404:
            return None
        self._raise_for_status(response)
        return response.json()

    @staticmethod
    def _raise_for_status(response: httpx.Response) -> None:
        if response.status_code in (403, 429) and (
            response.headers.get("x-ratelimit-remaining") == "0" or response.status_code == 429
        ):
            raise RateLimitedError(response.headers.get("x-ratelimit-reset"))
        if response.is_error:
            raise GitHubAPIError(f"GitHub API {response.status_code}: {response.text[:200]}")
