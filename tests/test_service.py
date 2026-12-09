import pytest

from vuln_mcp.github_client import RateLimitedError
from vuln_mcp.models import Dependency


async def test_vulnerable_version_reports_findings_most_severe_first(service):
    report = await service.check_package("pip", "requests", "2.19.0")

    assert report.vulnerable
    assert [f.cve_id for f in report.findings] == ["CVE-2018-18074", "CVE-2023-32681"]
    assert report.highest_severity == "high"
    assert report.findings[0].fixed_in == "2.20.0"
    # The lowest single upgrade that clears both advisories.
    assert report.recommended_version == "2.31.0"


async def test_withdrawn_advisories_are_excluded(service):
    report = await service.check_package("pip", "requests", "2.19.0")
    assert "GHSA-aaaa-bbbb-cccc" not in {f.ghsa_id for f in report.findings}


async def test_clean_version(service):
    report = await service.check_package("pip", "requests", "2.32.3")
    assert not report.vulnerable
    assert report.findings == [] and report.recommended_version is None


async def test_second_lookup_is_served_from_sql_cache(service, fake_github):
    first = await service.check_package("pip", "requests", "2.19.0")
    second = await service.check_package("pip", "Requests", "2.19.0")  # PEP 503 normalized

    assert not first.cache_hit and second.cache_hit
    assert len(fake_github.calls) == 1
    assert second.findings == first.findings


async def test_picks_the_range_the_version_falls_in(service):
    report = await service.check_package("pip", "django", "3.2.10")
    finding = report.findings[0]

    assert len(finding.vulnerable_ranges) == 2
    assert finding.fixed_in == "3.2.23"  # the 3.2 branch fix, not 4.2.7


async def test_check_dependencies_sorts_by_severity(service):
    report = await service.check_dependencies(
        "pip",
        [
            Dependency(package="requests", version="2.32.3"),
            Dependency(package="requests", version="2.19.0"),
        ],
    )
    assert report.checked == 2 and report.vulnerable_count == 1
    assert report.reports[0].version == "2.19.0"


async def test_batch_limit(service):
    deps = [Dependency(package="requests", version="2.32.3")] * 3
    with pytest.raises(ValueError):
        await service.check_dependencies("pip", deps, max_batch=2)


async def test_get_advisory_by_cve_and_ghsa(service):
    by_cve = await service.get_advisory("cve-2023-32681")
    by_ghsa = await service.get_advisory("GHSA-J8R2-6X86-Q33Q")

    assert by_cve.ghsa_id == by_ghsa.ghsa_id == "GHSA-j8r2-6x86-q33q"
    assert by_cve.affected[0].first_patched == "2.31.0"


async def test_rejects_malformed_ids_and_input(service):
    with pytest.raises(ValueError):
        await service.get_advisory("not-an-id; DROP TABLE advisories")
    with pytest.raises(ValueError):
        await service.check_package("pip", "requests", "1.0; rm -rf /")


async def test_rate_limit_surfaces_clearly(service, fake_github):
    fake_github.rate_limited = True
    with pytest.raises(RateLimitedError):
        await service.check_package("pip", "requests", "2.19.0")


async def test_every_call_is_audited(service):
    await service.check_package("pip", "requests", "2.19.0")
    await service.check_package("pip", "requests", "2.19.0")
    rows = service.repo.conn.execute(
        "SELECT tool, result_count, cache_hit FROM tool_calls ORDER BY id"
    ).fetchall()
    assert [tuple(r) for r in rows] == [("check_package", 2, 0), ("check_package", 2, 1)]


async def test_severity_report(service):
    await service.check_package("pip", "requests", "2.19.0")
    await service.check_package("pip", "django", "3.2.10")
    report = service.repo.severity_report()
    assert report[0] == {"severity": "high", "advisories": 2, "affected_versions": 2}
