"""Business logic shared by the MCP tools and the REST API."""

import asyncio
import re
from collections import OrderedDict

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .db import Repository, normalize_package
from .github_client import GitHubAdvisoryClient
from .models import (
    AdvisoryDetail,
    AffectedPackage,
    Dependency,
    DependencyReport,
    Finding,
    PackageReport,
)

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$", re.IGNORECASE)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _pip_range_matches(vulnerable_range: str, version: str) -> bool | None:
    """GitHub writes ranges like '>= 2.0, < 2.31.0'. None means we could not decide."""
    try:
        return Version(version) in SpecifierSet(vulnerable_range.replace(" ", ""))
    except (InvalidSpecifier, InvalidVersion):
        return None


def _max_version(versions: list[str]) -> str | None:
    parsed = []
    for v in versions:
        try:
            parsed.append((Version(v), v))
        except InvalidVersion:
            return None
    return max(parsed)[1] if parsed else None


class VulnerabilityService:
    def __init__(self, client: GitHubAdvisoryClient, repo: Repository, cache_ttl_hours: float):
        self.client = client
        self.repo = repo
        self.cache_ttl_hours = cache_ttl_hours

    async def check_package(self, ecosystem: str, package: str, version: str) -> PackageReport:
        Dependency(package=package, version=version)  # validates input shape
        name = normalize_package(ecosystem, package)

        cache_hit = self.repo.is_fresh(ecosystem, name, version, self.cache_ttl_hours)
        if not cache_hit:
            # GitHub does the version-range matching server side with affects=pkg@version.
            advisories = await self.client.list_advisories(
                {"ecosystem": ecosystem, "affects": f"{package}@{version}"}
            )
            self.repo.save_lookup(ecosystem, name, version, advisories)

        rows = self.repo.findings(ecosystem, name, version)
        findings = self._build_findings(ecosystem, version, rows)
        recommended = None
        if ecosystem == "pip" and findings and all(f.fixed_in for f in findings):
            recommended = _max_version([f.fixed_in for f in findings if f.fixed_in])

        report = PackageReport(
            ecosystem=ecosystem,
            package=name,
            version=version,
            vulnerable=bool(findings),
            finding_count=len(findings),
            highest_severity=findings[0].severity if findings else None,
            recommended_version=recommended,
            findings=findings,
            cache_hit=cache_hit,
        )
        self.repo.log_call(
            "check_package",
            {"ecosystem": ecosystem, "package": package, "version": version},
            len(findings),
            cache_hit,
        )
        return report

    async def check_dependencies(
        self, ecosystem: str, dependencies: list[Dependency], max_batch: int = 50
    ) -> DependencyReport:
        if len(dependencies) > max_batch:
            raise ValueError(f"At most {max_batch} dependencies per call")
        semaphore = asyncio.Semaphore(5)  # stay polite to the GitHub API

        async def one(dep: Dependency) -> PackageReport:
            async with semaphore:
                return await self.check_package(ecosystem, dep.package, dep.version)

        reports = await asyncio.gather(*(one(d) for d in dependencies))
        reports = sorted(
            reports,
            key=lambda r: (SEVERITY_RANK.get(r.highest_severity or "", 9), r.package),
        )
        return DependencyReport(
            ecosystem=ecosystem,
            checked=len(reports),
            vulnerable_count=sum(r.vulnerable for r in reports),
            reports=list(reports),
        )

    async def get_advisory(self, advisory_id: str) -> AdvisoryDetail | None:
        advisory_id = advisory_id.strip()
        if GHSA_RE.match(advisory_id):
            advisory_id = "GHSA" + advisory_id[4:].lower()
            data = await self.client.get_advisory(advisory_id)
            if data:
                self.repo.save_advisory(data)
        elif CVE_RE.match(advisory_id):
            advisory_id = advisory_id.upper()
            for data in await self.client.list_advisories({"cve_id": advisory_id}, max_pages=1):
                self.repo.save_advisory(data)
        else:
            raise ValueError("Expected a GHSA ID (GHSA-xxxx-xxxx-xxxx) or a CVE ID (CVE-YYYY-NNNN)")

        row, affected = self.repo.advisory(advisory_id)
        self.repo.log_call("get_advisory", {"id": advisory_id}, int(row is not None), False)
        if row is None:
            return None
        return AdvisoryDetail(
            ghsa_id=row["ghsa_id"],
            cve_id=row["cve_id"],
            summary=row["summary"],
            severity=row["severity"],
            cvss_score=row["cvss_score"],
            url=row["html_url"],
            published_at=row["published_at"],
            withdrawn=row["withdrawn_at"] is not None,
            affected=[AffectedPackage(**dict(a)) for a in affected],
        )

    @staticmethod
    def _build_findings(ecosystem: str, version: str, rows) -> list[Finding]:
        """Collapse SQL rows (one per range) into one finding per advisory."""
        grouped: OrderedDict[str, dict] = OrderedDict()
        for row in rows:
            entry = grouped.setdefault(row["ghsa_id"], {"row": row, "ranges": []})
            if row["vulnerable_range"] is not None:
                entry["ranges"].append((row["vulnerable_range"], row["first_patched"]))

        findings = []
        for ghsa_id, entry in grouped.items():
            row, ranges = entry["row"], entry["ranges"]
            fixed_in = None
            if len(ranges) == 1:
                fixed_in = ranges[0][1]
            elif ecosystem == "pip":
                # Several ranges (e.g. a 1.x and a 2.x branch): pick the one this version is in.
                matches = [p for r, p in ranges if _pip_range_matches(r, version)]
                fixed_in = matches[0] if len(matches) == 1 else None
            findings.append(
                Finding(
                    ghsa_id=ghsa_id,
                    cve_id=row["cve_id"],
                    summary=row["summary"],
                    severity=row["severity"],
                    cvss_score=row["cvss_score"],
                    url=row["html_url"],
                    vulnerable_ranges=[r for r, _ in ranges],
                    fixed_in=fixed_in,
                )
            )
        return findings
