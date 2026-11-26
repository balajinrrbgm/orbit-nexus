"""Core analysis engine that combines Orbit data into composite risk assessments."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from .client import OrbitDemoClient, OrbitLocalClient, OrbitRemoteClient
from .models import (
    ArchitectureResult,
    BlastRadiusResult,
    Expert,
    ExpertFinderResult,
    MergeRequestAnalysis,
    OrbitNexusConfig,
    OrbitUser,
    PipelineHealthResult,
    RiskScoreBreakdown,
    VulnerabilityResult,
)

logger = logging.getLogger(__name__)

# Type alias for any Orbit client
AnyOrbitClient = OrbitRemoteClient | OrbitDemoClient


class OrbitNexusEngine:
    """
    Core analysis engine for Orbit Nexus.

    Orchestrates five analyses against Orbit's knowledge graph and computes
    a composite, explainable risk score for any merge request.
    """

    def __init__(self, config: OrbitNexusConfig) -> None:
        self.config = config
        if config.demo_mode:
            self._client: AnyOrbitClient = OrbitDemoClient(config)
        else:
            self._client = OrbitRemoteClient(config)

    async def analyze_mr(
        self,
        project_path: str,
        mr_iid: int,
        changed_files: list[str],
        mr_title: str = "",
        mr_web_url: str | None = None,
    ) -> MergeRequestAnalysis:
        """
        Run a complete analysis on a merge request.

        Executes five parallel analyses:
        1. Blast radius (code graph traversal)
        2. Expert routing (SDLC contributor data)
        3. Vulnerability scan (security graph)
        4. Architecture impact (coupling metrics)
        5. Pipeline health (CI/CD stability)
        """
        group_path = self.config.orbit_group or project_path.rsplit("/", 1)[0]

        logger.info("Analyzing MR !%d in %s (%d files)", mr_iid, project_path, len(changed_files))

        # Run all analyses concurrently
        import anyio

        blast_radius_result: BlastRadiusResult = BlastRadiusResult(target_files=changed_files)
        expert_result: ExpertFinderResult = ExpertFinderResult(target_path=project_path)
        vuln_result: VulnerabilityResult = VulnerabilityResult(scanned_path=project_path)
        arch_result: ArchitectureResult = ArchitectureResult(group_or_project=group_path)
        pipeline_result: PipelineHealthResult = PipelineHealthResult(project_path=project_path)

        async with anyio.create_task_group() as tg:
            async def _blast_radius() -> None:
                nonlocal blast_radius_result
                blast_radius_result = await self._analyze_blast_radius(
                    group_path, changed_files
                )

            async def _experts() -> None:
                nonlocal expert_result
                expert_result = await self._find_experts(group_path, project_path)

            async def _vulns() -> None:
                nonlocal vuln_result
                vuln_result = await self._scan_vulnerabilities(group_path, project_path)

            async def _arch() -> None:
                nonlocal arch_result
                arch_result = await self._check_architecture(group_path)

            async def _pipeline() -> None:
                nonlocal pipeline_result
                pipeline_result = await self._check_pipeline_health(group_path, project_path)

            tg.start_soon(_blast_radius)
            tg.start_soon(_experts)
            tg.start_soon(_vulns)
            tg.start_soon(_arch)
            tg.start_soon(_pipeline)

        # Compute composite risk score
        risk_breakdown = _compute_risk_breakdown(
            blast_radius=blast_radius_result,
            vulnerabilities=vuln_result,
            architecture=arch_result,
            experts=expert_result,
            pipeline=pipeline_result,
        )

        # Generate actionable recommendations
        recommendations = _generate_recommendations(
            blast_radius=blast_radius_result,
            vulnerabilities=vuln_result,
            architecture=arch_result,
            experts=expert_result,
            risk_breakdown=risk_breakdown,
        )

        return MergeRequestAnalysis(
            mr_iid=mr_iid,
            project_path=project_path,
            mr_title=mr_title,
            mr_web_url=mr_web_url,
            changed_files=changed_files,
            blast_radius=blast_radius_result,
            experts=expert_result,
            vulnerabilities=vuln_result,
            architecture=arch_result,
            pipeline_health=pipeline_result,
            risk_breakdown=risk_breakdown,
            recommended_actions=recommendations,
        )

    async def _analyze_blast_radius(
        self, group_path: str, file_paths: list[str]
    ) -> BlastRadiusResult:
        try:
            importers = await self._client.find_importers(group_path, file_paths)
            projects = await self._client.find_affected_projects(group_path, file_paths)
            return BlastRadiusResult(
                target_files=file_paths,
                direct_importers=importers,
                affected_projects=projects,
            )
        except Exception as e:
            logger.warning("Blast radius analysis failed: %s", e)
            return BlastRadiusResult(target_files=file_paths)

    async def _find_experts(
        self, group_path: str, project_path: str
    ) -> ExpertFinderResult:
        try:
            contributors = await self._client.find_top_contributors(
                group_path, project_path, limit=10
            )
            experts = _build_expert_list(contributors)
            return ExpertFinderResult(
                target_path=project_path,
                experts=experts,
                bus_factor=len(experts),
                knowledge_silo_risk=len(experts) <= 1,
            )
        except Exception as e:
            logger.warning("Expert finder failed: %s", e)
            return ExpertFinderResult(target_path=project_path)

    async def _scan_vulnerabilities(
        self, group_path: str, project_path: str
    ) -> VulnerabilityResult:
        try:
            vulns = await self._client.find_vulnerabilities(
                group_path=group_path,
                project_path=project_path,
                severities=["critical", "high", "medium"],
            )
            return VulnerabilityResult(scanned_path=project_path, vulnerabilities=vulns)
        except Exception as e:
            logger.warning("Vulnerability scan failed: %s", e)
            return VulnerabilityResult(scanned_path=project_path)

    async def _check_architecture(self, group_path: str) -> ArchitectureResult:
        try:
            hotspots = await self._client.find_coupling_hotspots(
                group_path=group_path,
                limit=20,
                threshold=self.config.coupling_threshold,
            )
            return ArchitectureResult(
                group_or_project=group_path,
                coupling_hotspots=hotspots,
                health_score=_compute_arch_health(hotspots),
            )
        except Exception as e:
            logger.warning("Architecture check failed: %s", e)
            return ArchitectureResult(group_or_project=group_path)

    async def _check_pipeline_health(
        self, group_path: str, project_path: str
    ) -> PipelineHealthResult:
        try:
            stats = await self._client.get_pipeline_stats(group_path, project_path)
            reverts = await self._client.count_recent_reverts(group_path, project_path)
            open_mrs = await self._client.count_open_mrs(group_path, project_path)
            total = sum(stats.values())
            return PipelineHealthResult(
                project_path=project_path,
                total_pipelines=total,
                failed_count=stats.get("failed", 0),
                passed_count=stats.get("success", 0),
                recent_reverts=reverts,
                open_mr_count=open_mrs,
            )
        except Exception as e:
            logger.warning("Pipeline health check failed: %s", e)
            return PipelineHealthResult(project_path=project_path)


# ─── Score computation helpers ────────────────────────────────────────────────


def _compute_risk_breakdown(
    blast_radius: BlastRadiusResult,
    vulnerabilities: VulnerabilityResult,
    architecture: ArchitectureResult,
    experts: ExpertFinderResult,
    pipeline: PipelineHealthResult,
) -> RiskScoreBreakdown:
    br_score = blast_radius.blast_radius_score
    vuln_score = vulnerabilities.vulnerability_score
    arch_score = architecture.architecture_impact_score
    exp_score = experts.expert_coverage_score
    vel_score = pipeline.velocity_score

    br_contrib = br_score * 0.35
    vuln_contrib = vuln_score * 0.25
    arch_contrib = arch_score * 0.20
    exp_contrib = exp_score * 0.15
    vel_contrib = vel_score * 0.05

    return RiskScoreBreakdown(
        blast_radius_score=br_score,
        vulnerability_score=vuln_score,
        architecture_score=arch_score,
        expert_coverage_score=exp_score,
        velocity_score=vel_score,
        blast_radius_contribution=br_contrib,
        vulnerability_contribution=vuln_contrib,
        architecture_contribution=arch_contrib,
        expert_coverage_contribution=exp_contrib,
        velocity_contribution=vel_contrib,
    )


def _build_expert_list(contributors: list[dict]) -> list[Expert]:
    """Convert Orbit contributor data to ranked Expert objects."""
    experts: list[Expert] = []
    max_mrs = max((c.get("merged_mrs", 0) for c in contributors), default=1)

    for c in contributors:
        merged_mrs = c.get("merged_mrs", 0)
        last_contribution_str = c.get("last_contribution", "")

        # Compute recency score (decays over 90 days)
        last_contribution_days: int | None = None
        recency_score = 0.5
        if last_contribution_str:
            try:
                last_dt = datetime.fromisoformat(
                    last_contribution_str.replace("Z", "+00:00")
                )
                now = datetime.now(tz=timezone.utc)
                days_ago = (now - last_dt).days
                last_contribution_days = days_ago
                import math
                recency_score = math.exp(-days_ago / 90)
            except (ValueError, TypeError):
                pass

        authorship_score = merged_mrs / max_mrs if max_mrs > 0 else 0.0
        composite = (
            0.55 * authorship_score
            + 0.30 * recency_score
            + 0.15 * min(merged_mrs / 50, 1.0)  # depth bonus
        ) * 100

        experts.append(
            Expert(
                user=OrbitUser(
                    username=c.get("username", "unknown"),
                    name=c.get("name"),
                ),
                authorship_score=authorship_score * 100,
                recency_score=recency_score * 100,
                composite_score=composite,
                merged_mrs_in_area=merged_mrs,
                last_contribution_days=last_contribution_days,
                is_knowledge_silo_risk=merged_mrs > 20 and len(contributors) <= 2,
            )
        )

    return sorted(experts, key=lambda e: e.composite_score, reverse=True)


def _compute_arch_health(hotspots: list) -> int:
    """Compute architecture health score (0-100, higher = healthier)."""
    exceeded = sum(1 for h in hotspots if h.is_threshold_exceeded)
    penalty = min(exceeded * 8, 60)
    return max(0, 100 - penalty)


def _generate_recommendations(
    blast_radius: BlastRadiusResult,
    vulnerabilities: VulnerabilityResult,
    architecture: ArchitectureResult,
    experts: ExpertFinderResult,
    risk_breakdown: RiskScoreBreakdown,
) -> list[str]:
    """Generate prioritized, actionable recommendations from analysis results."""
    recommendations: list[str] = []

    # Critical: vulnerabilities
    if vulnerabilities.critical_count > 0:
        recommendations.append(
            f"⚠️ **BLOCK**: Resolve {vulnerabilities.critical_count} critical "
            f"vulnerability/ies in blast radius before merge"
        )
    elif vulnerabilities.high_count > 0:
        recommendations.append(
            f"🔴 **REQUIRED**: Review {vulnerabilities.high_count} high-severity "
            f"vulnerability/ies — security team approval needed"
        )

    # High coupling violation
    exceeded = [h for h in architecture.coupling_hotspots if h.is_threshold_exceeded]
    if exceeded:
        top = exceeded[0]
        recommendations.append(
            f"🏗️ **REQUIRED**: `{top.file_path}` has coupling score {top.coupling_score} "
            f"(threshold: {20}) — consider extracting an interface"
        )

    # Expert review
    if experts.top_expert:
        e = experts.top_expert
        recommendations.append(
            f"📋 **REQUIRED**: Request review from `@{e.user.username}` "
            f"({e.merged_mrs_in_area} MRs in area, score: {e.composite_score:.0f}/100)"
        )
    elif experts.knowledge_silo_risk:
        recommendations.append(
            "⚠️ **REQUIRED**: Knowledge silo detected — schedule architecture review"
        )

    # Large blast radius
    if blast_radius.affected_project_count > 3:
        recommendations.append(
            f"💡 **SUGGESTED**: {blast_radius.affected_project_count} projects affected — "
            f"consider a feature flag for gradual rollout"
        )
    elif blast_radius.direct_importer_count > 10:
        recommendations.append(
            f"💡 **SUGGESTED**: {blast_radius.direct_importer_count} direct importers — "
            f"coordinate with dependent teams before merge"
        )

    # Generic test coverage reminder for high blast radius
    if blast_radius.blast_radius_score > 60 and len(recommendations) < 5:
        recommendations.append(
            "📝 **OPTIONAL**: Add integration tests covering the affected cross-project paths"
        )

    return recommendations[:6]  # cap at 6 recommendations
