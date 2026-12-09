"""A fake GitHub Advisory API, so tests are fast, offline and deterministic."""

import httpx
import pytest

from vuln_mcp.config import Settings
from vuln_mcp.db import Repository
from vuln_mcp.github_client import GitHubAdvisoryClient
from vuln_mcp.service import VulnerabilityService


def advisory(ghsa, cve, severity, score, package, ranges, withdrawn=None, ecosystem="pip"):
    return {
        "ghsa_id": ghsa,
        "cve_id": cve,
        "summary": f"{package} issue {ghsa}",
        "severity": severity,
        "html_url": f"https://github.com/advisories/{ghsa}",
        "published_at": "2023-05-26T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
        "withdrawn_at": withdrawn,
        "cvss_severities": {"cvss_v3": {"score": score}, "cvss_v4": {"score": None}},
        "vulnerabilities": [
            {
                "package": {"ecosystem": ecosystem, "name": package},
                "vulnerable_version_range": rng,
                "first_patched_version": patched,
            }
            for rng, patched in ranges
        ],
    }


REQUESTS_LEAK = advisory(
    "GHSA-j8r2-6x86-q33q",
    "CVE-2023-32681",
    "medium",
    6.1,
    "requests",
    [("< 2.31.0", "2.31.0")],
)
REQUESTS_AUTH = advisory(
    "GHSA-x84v-xcm2-53pg",
    "CVE-2018-18074",
    "high",
    7.5,
    "requests",
    [("<= 2.19.1", "2.20.0")],
)
REQUESTS_WITHDRAWN = advisory(
    "GHSA-aaaa-bbbb-cccc",
    None,
    "low",
    2.0,
    "requests",
    [("< 3.0", "3.0")],
    withdrawn="2024-02-01T00:00:00Z",
)
DJANGO_MULTI = advisory(
    "GHSA-qrw5-5h28-6cmg",
    "CVE-2023-46695",
    "high",
    7.5,
    "Django",
    [(">= 4.2, < 4.2.7", "4.2.7"), (">= 3.2, < 3.2.23", "3.2.23")],
)

AFFECTS = {
    "requests@2.19.0": [REQUESTS_AUTH, REQUESTS_LEAK, REQUESTS_WITHDRAWN],
    "requests@2.32.3": [],
    "django@3.2.10": [DJANGO_MULTI],
}


class FakeGitHub:
    def __init__(self):
        self.calls: list[httpx.Request] = []
        self.rate_limited = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.rate_limited:
            return httpx.Response(
                403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1700000000"}
            )
        if request.url.path == "/advisories":
            params = request.url.params
            if "affects" in params:
                return httpx.Response(200, json=AFFECTS.get(params["affects"].lower(), []))
            if "cve_id" in params:
                hits = [
                    a
                    for a in AFFECTS["requests@2.19.0"] + [DJANGO_MULTI]
                    if a["cve_id"] == params["cve_id"]
                ]
                return httpx.Response(200, json=hits)
        if request.url.path.startswith("/advisories/"):
            ghsa = request.url.path.rsplit("/", 1)[1]
            for adv in AFFECTS["requests@2.19.0"] + [DJANGO_MULTI]:
                if adv["ghsa_id"].lower() == ghsa.lower():
                    return httpx.Response(200, json=adv)
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(404)


@pytest.fixture
def fake_github():
    return FakeGitHub()


@pytest.fixture
def settings(tmp_path):
    return Settings(
        github_token=None, db_path=str(tmp_path / "test.db"), cache_ttl_hours=6, api_key=None
    )


@pytest.fixture
def service(fake_github, settings):
    client = GitHubAdvisoryClient(transport=httpx.MockTransport(fake_github.handler))
    svc = VulnerabilityService(client, Repository(settings.db_path), settings.cache_ttl_hours)
    yield svc
    svc.repo.close()
