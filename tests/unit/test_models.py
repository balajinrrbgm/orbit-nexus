"""Unit tests for Orbit Nexus core models."""

from __future__ import annotations

import pytest

from orbit_nexus.models import (
    BlastRadiusResult,
    CouplingHotspot,
    ExpertFinderResult,
    MergeRequestAnalysis,
    OrbitImportedSymbol,
    OrbitNexusConfig,
    OrbitProject,
    OrbitUser,
    Expert,
    PipelineHealthResult,
    RiskLevel,
    RiskScoreBreakdown,
    VulnerabilityResult,
    ArchitectureResult,
    OrbitVulnerability,
    VulnerabilitySeverity,
    VulnerabilityState,
)
from datetime import datetime


class TestRiskLevel:
    def test_from_score_minimal(self):
        assert RiskLevel.from_score(10) == RiskLevel.MINIMAL

    def test_from_score_low(self):
        assert RiskLevel.from_score(30) == RiskLevel.LOW

    def test_from_score_medium(self):
        assert RiskLevel.from_score(60) == RiskLevel.MEDIUM

    def test_from_score_high(self):
        assert RiskLevel.from_score(80) == RiskLevel.HIGH

    def test_from_score_critical(self):
        assert RiskLevel.from_score(95) == RiskLevel.CRITICAL

    def test_from_score_boundaries(self):
        assert RiskLevel.from_score(25) == RiskLevel.MINIMAL
        assert RiskLevel.from_score(26) == RiskLevel.LOW
        assert RiskLevel.from_score(50) == RiskLevel.LOW
        assert RiskLevel.from_score(51) == RiskLevel.MEDIUM
        assert RiskLevel.from_score(70) == RiskLevel.MEDIUM
        assert RiskLevel.from_score(71) == RiskLevel.HIGH
        assert RiskLevel.from_score(85) == RiskLevel.HIGH
        assert RiskLevel.from_score(86) == RiskLevel.CRITICAL

    def test_emoji_returns_string(self):
        for level in RiskLevel:
            assert isinstance(level.emoji, str)
            assert len(level.emoji) > 0

    def test_merge_strategy_returns_string(self):
        for level in RiskLevel:
            assert isinstance(level.merge_strategy, str)
            assert len(level.merge_strategy) > 0


class TestBlastRadiusResult:
    def test_empty_result(self):
        result = BlastRadiusResult(target_files=["src/main.py"])
        assert result.direct_importer_count == 0
        assert result.affected_project_count == 0
        assert result.blast_radius_score == 0

    def test_score_increases_with_importers(self):
        result_small = BlastRadiusResult(
            target_files=["src/main.py"],
            direct_importers=[
                OrbitImportedSymbol(file_path="a.py", import_path="main"),
            ],
            affected_projects=[OrbitProject(name="proj", full_path="g/proj")],
        )
        result_large = BlastRadiusResult(
            target_files=["src/main.py"],
            direct_importers=[
                OrbitImportedSymbol(file_path=f"{i}.py", import_path="main")
                for i in range(20)
            ],
            affected_projects=[
                OrbitProject(name=f"proj{i}", full_path=f"g/proj{i}")
                for i in range(5)
            ],
        )
        assert result_large.blast_radius_score > result_small.blast_radius_score

    def test_score_capped_at_100(self):
        result = BlastRadiusResult(
            target_files=["src/main.py"],
            direct_importers=[
                OrbitImportedSymbol(file_path=f"{i}.py", import_path="main")
                for i in range(100)
            ],
            affected_projects=[
                OrbitProject(name=f"proj{i}", full_path=f"g/proj{i}")
                for i in range(10)
            ],
        )
        assert result.blast_radius_score <= 100


class TestVulnerabilityResult:
    def test_counts_critical_and_high(self):
        vulns = [
            OrbitVulnerability(title="A", severity=VulnerabilitySeverity.CRITICAL, state=VulnerabilityState.DETECTED),
            OrbitVulnerability(title="B", severity=VulnerabilitySeverity.CRITICAL, state=VulnerabilityState.DETECTED),
            OrbitVulnerability(title="C", severity=VulnerabilitySeverity.HIGH, state=VulnerabilityState.DETECTED),
            OrbitVulnerability(title="D", severity=VulnerabilitySeverity.MEDIUM, state=VulnerabilityState.DETECTED),
        ]
        result = VulnerabilityResult(scanned_path="acme/payments", vulnerabilities=vulns)
        assert result.critical_count == 2
        assert result.high_count == 1

    def test_vulnerability_score_increases_with_severity(self):
        no_vulns = VulnerabilityResult(scanned_path="p")
        high_vulns = VulnerabilityResult(
            scanned_path="p",
            vulnerabilities=[
                OrbitVulnerability(title="A", severity=VulnerabilitySeverity.CRITICAL, state=VulnerabilityState.DETECTED)
            ],
        )
        assert high_vulns.vulnerability_score > no_vulns.vulnerability_score

    def test_vulnerability_score_capped_at_100(self):
        vulns = [
            OrbitVulnerability(title=f"V{i}", severity=VulnerabilitySeverity.CRITICAL, state=VulnerabilityState.DETECTED)
            for i in range(10)
        ]
        result = VulnerabilityResult(scanned_path="p", vulnerabilities=vulns)
        assert result.vulnerability_score <= 100


class TestRiskScoreBreakdown:
    def test_total_score_computation(self):
        breakdown = RiskScoreBreakdown(
            blast_radius_score=80,
            vulnerability_score=60,
            architecture_score=50,
            expert_coverage_score=40,
            velocity_score=30,
        )
        expected = round(80 * 0.35 + 60 * 0.25 + 50 * 0.20 + 40 * 0.15 + 30 * 0.05)
        assert breakdown.total_score == expected

    def test_total_score_capped_at_100(self):
        breakdown = RiskScoreBreakdown(
            blast_radius_score=100,
            vulnerability_score=100,
            architecture_score=100,
            expert_coverage_score=100,
            velocity_score=100,
        )
        assert breakdown.total_score == 100

    def test_zero_scores(self):
        breakdown = RiskScoreBreakdown(
            blast_radius_score=0,
            vulnerability_score=0,
            architecture_score=0,
            expert_coverage_score=0,
            velocity_score=0,
        )
        assert breakdown.total_score == 0


class TestMergeRequestAnalysis:
    def _make_analysis(self, total_score: int = 50) -> MergeRequestAnalysis:
        return MergeRequestAnalysis(
            mr_iid=42,
            project_path="acme/payments",
            changed_files=["src/main.py"],
            blast_radius=BlastRadiusResult(target_files=["src/main.py"]),
            experts=ExpertFinderResult(target_path="acme/payments"),
            vulnerabilities=VulnerabilityResult(scanned_path="acme/payments"),
            architecture=ArchitectureResult(group_or_project="acme"),
            pipeline_health=PipelineHealthResult(project_path="acme/payments"),
            risk_breakdown=RiskScoreBreakdown(
                blast_radius_score=total_score,
                vulnerability_score=total_score,
                architecture_score=total_score,
                expert_coverage_score=total_score,
                velocity_score=total_score,
            ),
        )

    def test_risk_level_from_score(self):
        for score, expected_level in [
            (20, RiskLevel.MINIMAL),
            (40, RiskLevel.LOW),
            (65, RiskLevel.MEDIUM),
            (82, RiskLevel.HIGH),
            (90, RiskLevel.CRITICAL),
        ]:
            analysis = self._make_analysis(score)
            assert analysis.risk_level == expected_level

    def test_to_markdown_comment_contains_score(self):
        analysis = self._make_analysis(75)
        comment = analysis.to_markdown_comment()
        assert "Risk Assessment" in comment
        assert "Blast Radius" in comment
        assert "Vulnerabilities" in comment
        assert "Suggested Reviewers" in comment

    def test_to_markdown_comment_with_vulns(self):
        analysis = self._make_analysis(80)
        analysis.vulnerabilities = VulnerabilityResult(
            scanned_path="acme/payments",
            vulnerabilities=[
                OrbitVulnerability(
                    title="SQL Injection",
                    severity=VulnerabilitySeverity.HIGH,
                    state=VulnerabilityState.DETECTED,
                )
            ],
        )
        comment = analysis.to_markdown_comment()
        assert "HIGH" in comment

    def test_to_markdown_comment_with_experts(self):
        analysis = self._make_analysis(60)
        analysis.experts = ExpertFinderResult(
            target_path="acme/payments",
            experts=[
                Expert(
                    user=OrbitUser(username="alice", name="Alice"),
                    composite_score=85.0,
                    merged_mrs_in_area=12,
                )
            ],
        )
        comment = analysis.to_markdown_comment()
        assert "@alice" in comment


class TestOrbitNexusConfig:
    def test_defaults(self):
        config = OrbitNexusConfig(gitlab_token="test-token")
        assert config.orbit_base_url == "https://gitlab.com"
        assert config.coupling_threshold == 20
        assert config.demo_mode is False

    def test_demo_mode(self):
        config = OrbitNexusConfig(gitlab_token="test-token", demo_mode=True)
        assert config.demo_mode is True


class TestPipelineHealthResult:
    def test_failure_rate(self):
        result = PipelineHealthResult(
            project_path="acme/proj",
            total_pipelines=100,
            failed_count=20,
            passed_count=80,
        )
        assert result.failure_rate == pytest.approx(0.20)

    def test_failure_rate_zero_when_no_pipelines(self):
        result = PipelineHealthResult(project_path="acme/proj")
        assert result.failure_rate == 0.0

    def test_velocity_score_increases_with_failures(self):
        low = PipelineHealthResult(project_path="p", total_pipelines=100, failed_count=5)
        high = PipelineHealthResult(project_path="p", total_pipelines=100, failed_count=50, recent_reverts=3)
        assert high.velocity_score > low.velocity_score
