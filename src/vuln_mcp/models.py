"""Typed inputs and outputs shared by the MCP tools and the REST API."""

from typing import Literal

from pydantic import BaseModel, Field

# Ecosystems supported by the GitHub Advisory Database REST API.
Ecosystem = Literal[
    "actions",
    "composer",
    "erlang",
    "go",
    "maven",
    "npm",
    "nuget",
    "pip",
    "pub",
    "rubygems",
    "rust",
    "swift",
]

# Allows scoped npm names (@scope/pkg), Go module paths and Maven group:artifact.
PACKAGE_PATTERN = r"^[A-Za-z0-9@][A-Za-z0-9@._/:\-]{0,213}$"
VERSION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9.+_\-]{0,63}$"


class Dependency(BaseModel):
    package: str = Field(pattern=PACKAGE_PATTERN, description="Package name, e.g. 'requests'")
    version: str = Field(pattern=VERSION_PATTERN, description="Exact version, e.g. '2.19.0'")


class Finding(BaseModel):
    ghsa_id: str
    cve_id: str | None
    summary: str
    severity: str
    cvss_score: float | None
    url: str | None
    vulnerable_ranges: list[str]
    fixed_in: str | None = Field(
        description="Lowest patched version for the range this version falls in; "
        "null if no fix is released or the range could not be determined"
    )


class PackageReport(BaseModel):
    ecosystem: str
    package: str
    version: str
    vulnerable: bool
    finding_count: int
    highest_severity: str | None
    recommended_version: str | None = Field(
        description="Lowest version that fixes every finding (pip only); null otherwise"
    )
    findings: list[Finding]
    cache_hit: bool


class DependencyReport(BaseModel):
    ecosystem: str
    checked: int
    vulnerable_count: int
    reports: list[PackageReport]


class AffectedPackage(BaseModel):
    ecosystem: str
    package: str
    vulnerable_range: str
    first_patched: str | None


class AdvisoryDetail(BaseModel):
    ghsa_id: str
    cve_id: str | None
    summary: str
    severity: str
    cvss_score: float | None
    url: str | None
    published_at: str | None
    withdrawn: bool
    affected: list[AffectedPackage]
