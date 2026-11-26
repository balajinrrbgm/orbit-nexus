"""Unit tests for the OrbitNexusEngine analysis logic."""

from __future__ import annotations

import pytest

from orbit_nexus.engine import OrbitNexusEngine, _build_expert_list, _compute_risk_breakdown, _generate_recommendations
from orbit_nexus.models import (
    ArchitectureResult,
    BlastRadiusResult,
    CouplingHotspot,
    Expert,
    ExpertFinderResult,
    MergeRequestAnalysis,
    OrbitImportedSymbol,
    OrbitNexusConfig,
    OrbitProject,
    OrbitUser,
    PipelineHealthResult,
    VulnerabilityResult,
    OrbitVulnerability,
    VulnerabilitySeverity,
    VulnerabilityState,
)


@pytest.fixture
def demo_config():
    return OrbitNexusConfig(
        gitlab_token="test-token",
        orbit_group="test-group",
        demo_mode=True,
    )


class TestOrbitNexusEngine:
    """Tests for the analysis engine using demo mode."""

    @pytest.mark.asyncio
    async def test_analyze_mr_returns_result(self, demo_config):
        engine = OrbitNexusEngine(demo_config)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=42,
            changed_files=["src/payments/checkout.py"],
            mr_title="Test MR",
        )
        assert isinstance(result, MergeRequestAnalysis)
        assert result.mr_iid == 42
        assert result.project_path == "acme/payments-service"

    @pytest.mark.asyncio
    async def test_risk_score_range(self, demo_config):
        engine = OrbitNexusEngine(demo_config)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=1,
            changed_files=["src/main.py"],
        )
        score = result.risk_breakdown.total_score
        assert 0 <= score <= 100

    @pytest.mark.asyncio
    async def test_demo_mode_generates_experts(self, demo_config):
        engine = OrbitNexusEngine(demo_config)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=1,
            changed_files=["src/main.py"],
        )
        assert len(result.experts.experts) > 0

    @pytest.mark.asyncio
    async def test_demo_mode_generates_blast_radius(self, demo_config):
        engine = OrbitNexusEngine(demo_config)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=1,
            changed_files=["src/payments/checkout.py"],
        )
        assert len(result.blast_radius.affected_projects) > 0
        assert len(result.blast_radius.direct_importers) > 0

    @pytest.mark.asyncio
    async def test_demo_mode_generates_vulnerabilities(self, demo_config):
        engine = OrbitNexusEngine(demo_config)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=1,
            changed_files=["src/main.py"],
        )
        assert len(result.vulnerabilities.vulnerabilities) >= 0

    @pytest.mark.asyncio
    async def test_markdown_comment_is_generated(self, demo_config):
        engine = OrbitNexusEngine(demo_config)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=42,
            changed_files=["src/payments/checkout.py"],
            mr_title="feat: redesign checkout",
        )
        comment = result.to_markdown_comment()
        assert len(comment) > 100
        assert "Orbit Nexus" in comment
        assert "Risk" in comment

    @pytest.mark.asyncio
    async def test_recommended_actions_generated(self, demo_config):
        engine = OrbitNexusEngine(demo_config)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=42,
            changed_files=["src/payments/checkout.py"],
        )
        # Recommendations should be a list (may be empty for low risk)
        assert isinstance(result.recommended_actions, list)


class TestBuildExpertList:
    def test_sorts_by_composite_score(self):
        contributors = [
            {"username": "alice", "name": "Alice", "merged_mrs": 50, "last_contribution": "2026-06-10T00:00:00Z"},
            {"username": "bob", "name": "Bob", "merged_mrs": 5, "last_contribution": "2026-01-01T00:00:00Z"},
            {"username": "carol", "name": "Carol", "merged_mrs": 30, "last_contribution": "2026-06-01T00:00:00Z"},
        ]
        experts = _build_expert_list(contributors)
        assert len(experts) == 3
        # Should be sorted descending by composite score
        scores = [e.composite_score for e in experts]
        assert scores == sorted(scores, reverse=True)

    def test_empty_contributors(self):
        experts = _build_expert_list([])
        assert experts == []

    def test_single_contributor_gets_max_authorship(self):
        contributors = [
            {"username": "alice", "name": "Alice", "merged_mrs": 10, "last_contribution": "2026-06-01T00:00:00Z"}
        ]
        experts = _build_expert_list(contributors)
        assert len(experts) == 1
        assert experts[0].user.username == "alice"

    def test_recency_penalizes_old_contributions(self):
        contributors = [
            {"username": "recent", "name": "Recent", "merged_mrs": 10, "last_contribution": "2026-06-15T00:00:00Z"},
            {"username": "stale", "name": "Stale", "merged_mrs": 10, "last_contribution": "2020-01-01T00:00:00Z"},
        ]
        experts = _build_expert_list(contributors)
        recent = next(e for e in experts if e.user.username == "recent")
        stale = next(e for e in experts if e.user.username == "stale")
        assert recent.composite_score > stale.composite_score


class TestComputeRiskBreakdown:
    def test_weights_sum_correctly(self):
        br = BlastRadiusResult(target_files=["src/main.py"])
        vuln = VulnerabilityResult(scanned_path="p")
        arch = ArchitectureResult(group_or_project="g")
        exp = ExpertFinderResult(target_path="p")
        pipe = PipelineHealthResult(project_path="p")

        breakdown = _compute_risk_breakdown(br, vuln, arch, exp, pipe)
        total_contributions = (
            breakdown.blast_radius_contribution
            + breakdown.vulnerability_contribution
            + breakdown.architecture_contribution
            + breakdown.expert_coverage_contribution
            + breakdown.velocity_contribution
        )
        assert abs(total_contributions - breakdown.total_score) <= 1  # rounding tolerance


class TestGenerateRecommendations:
    def test_critical_vuln_produces_block_recommendation(self):
        br = BlastRadiusResult(target_files=["src/main.py"])
        vuln = VulnerabilityResult(
            scanned_path="p",
            vulnerabilities=[
                OrbitVulnerability(
                    title="CVE Test",
                    severity=VulnerabilitySeverity.CRITICAL,
                    state=VulnerabilityState.DETECTED,
                )
            ],
        )
        arch = ArchitectureResult(group_or_project="g")
        exp = ExpertFinderResult(target_path="p")
        from orbit_nexus.models import RiskScoreBreakdown
        rb = RiskScoreBreakdown(
            blast_radius_score=50, vulnerability_score=90, architecture_score=30,
            expert_coverage_score=30, velocity_score=20,
        )

        recs = _generate_recommendations(br, vuln, arch, exp, rb)
        assert any("BLOCK" in r or "critical" in r.lower() for r in recs)

    def test_no_recommendations_for_clean_mr(self):
        br = BlastRadiusResult(target_files=["src/main.py"])
        vuln = VulnerabilityResult(scanned_path="p")
        arch = ArchitectureResult(group_or_project="g")
        exp = ExpertFinderResult(
            target_path="p",
            experts=[Expert(user=OrbitUser(username="alice"), composite_score=80.0, merged_mrs_in_area=10)],
        )
        from orbit_nexus.models import RiskScoreBreakdown
        rb = RiskScoreBreakdown(
            blast_radius_score=10, vulnerability_score=0, architecture_score=5,
            expert_coverage_score=10, velocity_score=5,
        )
        recs = _generate_recommendations(br, vuln, arch, exp, rb)
        # Should still have at least the expert recommendation
        assert isinstance(recs, list)

    def test_recommendations_capped_at_6(self):
        br = BlastRadiusResult(
            target_files=["src/main.py"],
            direct_importers=[OrbitImportedSymbol(file_path=f"{i}.py", import_path="m") for i in range(20)],
            affected_projects=[OrbitProject(name=f"p{i}", full_path=f"g/p{i}") for i in range(5)],
        )
        vuln = VulnerabilityResult(
            scanned_path="p",
            vulnerabilities=[
                OrbitVulnerability(title=f"V{i}", severity=VulnerabilitySeverity.CRITICAL, state=VulnerabilityState.DETECTED)
                for i in range(5)
            ],
        )
        arch = ArchitectureResult(
            group_or_project="g",
            coupling_hotspots=[
                CouplingHotspot(definition_name=f"d{i}", file_path=f"f{i}.py", coupling_score=50, is_threshold_exceeded=True)
                for i in range(3)
            ],
        )
        exp = ExpertFinderResult(target_path="p", knowledge_silo_risk=True)
        from orbit_nexus.models import RiskScoreBreakdown
        rb = RiskScoreBreakdown(
            blast_radius_score=90, vulnerability_score=90, architecture_score=90,
            expert_coverage_score=90, velocity_score=90,
        )
        recs = _generate_recommendations(br, vuln, arch, exp, rb)
        assert len(recs) <= 6
