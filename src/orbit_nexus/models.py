"""Pydantic models for Orbit Nexus data structures."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, HttpUrl, computed_field


# ─── Enums ────────────────────────────────────────────────────────────────────


class RiskLevel(str, Enum):
    MINIMAL = "MINIMAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @classmethod
    def from_score(cls, score: int) -> "RiskLevel":
        if score <= 25:
            return cls.MINIMAL
        if score <= 50:
            return cls.LOW
        if score <= 70:
            return cls.MEDIUM
        if score <= 85:
            return cls.HIGH
        return cls.CRITICAL

    @property
    def emoji(self) -> str:
        return {
            "MINIMAL": "🟢",
            "LOW": "🟡",
            "MEDIUM": "🟠",
            "HIGH": "🔴",
            "CRITICAL": "💀",
        }[self.value]

    @property
    def merge_strategy(self) -> str:
        return {
            "MINIMAL": "Merge freely — standard review sufficient",
            "LOW": "Merge after standard review",
            "MEDIUM": "Require 2 expert approvals, run full test suite",
            "HIGH": "Require architect sign-off, consider feature flag",
            "CRITICAL": "Block merge — resolve vulnerabilities & reduce blast radius first",
        }[self.value]


class VulnerabilitySeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class VulnerabilityState(str, Enum):
    DETECTED = "detected"
    CONFIRMED = "confirmed"
    DISMISSED = "dismissed"
    RESOLVED = "resolved"


# ─── Orbit Graph Entities ────────────────────────────────────────────────────


class OrbitProject(BaseModel):
    name: str
    full_path: str
    description: str | None = None
    web_url: str | None = None


class OrbitFile(BaseModel):
    path: str
    project_path: str | None = None
    branch: str | None = None


class OrbitDefinition(BaseModel):
    name: str
    fqn: str | None = None
    file_path: str
    kind: str | None = None  # function, class, method, etc.


class OrbitImportedSymbol(BaseModel):
    file_path: str
    import_path: str
    identifier_name: str | None = None


class OrbitUser(BaseModel):
    username: str
    name: str | None = None
    public_email: str | None = None


class OrbitMergeRequest(BaseModel):
    id: int | None = None
    iid: int | None = None
    title: str
    state: str
    web_url: str | None = None
    merged_at: datetime | None = None
    created_at: datetime | None = None
    author_username: str | None = None
    project_path: str | None = None


class OrbitVulnerability(BaseModel):
    title: str
    severity: VulnerabilitySeverity
    state: VulnerabilityState
    report_type: str | None = None
    description: str | None = None
    project_path: str | None = None
    cve: str | None = None


class OrbitPipeline(BaseModel):
    id: int | None = None
    status: str
    project_path: str | None = None
    created_at: datetime | None = None
    finished_at: datetime | None = None
    ref: str | None = None


# ─── Analysis Results ─────────────────────────────────────────────────────────


class BlastRadiusResult(BaseModel):
    """Result of a blast radius analysis."""

    target_files: list[str] = Field(default_factory=list)
    direct_importers: list[OrbitImportedSymbol] = Field(default_factory=list)
    affected_definitions: list[OrbitDefinition] = Field(default_factory=list)
    affected_projects: list[OrbitProject] = Field(default_factory=list)
    cross_project_imports: list[dict[str, Any]] = Field(default_factory=list)

    @property
    def direct_importer_count(self) -> int:
        return len(self.direct_importers)

    @property
    def affected_project_count(self) -> int:
        return len(self.affected_projects)

    @property
    def blast_radius_score(self) -> int:
        """Compute blast radius sub-score (0-100)."""
        score = (
            min(self.direct_importer_count * 3, 50)
            + min(self.affected_project_count * 15, 40)
            + (10 if self.affected_project_count > 2 else 0)
        )
        return min(100, score)


class Expert(BaseModel):
    """A ranked code expert/reviewer."""

    user: OrbitUser
    authorship_score: float = 0.0
    review_score: float = 0.0
    recency_score: float = 0.0
    composite_score: float = 0.0
    merged_mrs_in_area: int = 0
    reviews_given: int = 0
    last_contribution_days: int | None = None
    is_knowledge_silo_risk: bool = False


class ExpertFinderResult(BaseModel):
    """Result of an expert finder analysis."""

    target_path: str
    experts: list[Expert] = Field(default_factory=list)
    knowledge_silo_risk: bool = False
    bus_factor: int = 0

    @property
    def top_expert(self) -> Expert | None:
        return self.experts[0] if self.experts else None

    @property
    def expert_coverage_score(self) -> int:
        """Risk score based on expert availability (0-100, higher = more risk)."""
        if not self.experts:
            return 100
        if self.bus_factor <= 1:
            return 80
        if self.bus_factor <= 2:
            return 50
        return max(0, 100 - self.bus_factor * 15)


class VulnerabilityResult(BaseModel):
    """Result of a vulnerability scan."""

    scanned_path: str
    vulnerabilities: list[OrbitVulnerability] = Field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == VulnerabilitySeverity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == VulnerabilitySeverity.HIGH)

    @property
    def vulnerability_score(self) -> int:
        """Compute vulnerability sub-score (0-100)."""
        score = (
            min(self.critical_count * 40, 80)
            + min(self.high_count * 15, 60)
        )
        return min(100, score)


class CouplingHotspot(BaseModel):
    """A code entity with high coupling (many importers)."""

    definition_name: str
    file_path: str
    kind: str | None = None
    coupling_score: int
    is_threshold_exceeded: bool = False


class ArchitectureResult(BaseModel):
    """Result of an architecture analysis."""

    group_or_project: str
    coupling_hotspots: list[CouplingHotspot] = Field(default_factory=list)
    bus_factor_risks: list[dict[str, Any]] = Field(default_factory=list)
    dead_code_candidates: list[str] = Field(default_factory=list)
    circular_dependencies: list[tuple[str, str]] = Field(default_factory=list)
    cross_boundary_violations: list[dict[str, Any]] = Field(default_factory=list)
    health_score: int = 100

    @property
    def architecture_impact_score(self) -> int:
        """Compute architecture sub-score (0-100)."""
        score = (
            min(len(self.coupling_hotspots) * 8, 40)
            + min(len(self.circular_dependencies) * 50, 50)
            + min(len(self.bus_factor_risks) * 10, 30)
        )
        return min(100, score)


class PipelineHealthResult(BaseModel):
    """Result of a pipeline health analysis."""

    project_path: str
    total_pipelines: int = 0
    failed_count: int = 0
    passed_count: int = 0
    recent_reverts: int = 0
    open_mr_count: int = 0

    @property
    def failure_rate(self) -> float:
        if self.total_pipelines == 0:
            return 0.0
        return self.failed_count / self.total_pipelines

    @property
    def velocity_score(self) -> int:
        """Compute SDLC velocity sub-score (0-100)."""
        score = (
            min(int(self.failure_rate * 100), 50)
            + min(self.recent_reverts * 25, 50)
            + min(self.open_mr_count * 3, 20)
        )
        return min(100, score)


# ─── Composite Risk Score ─────────────────────────────────────────────────────


class RiskScoreBreakdown(BaseModel):
    """Detailed breakdown of a composite risk score."""

    blast_radius_score: int
    vulnerability_score: int
    architecture_score: int
    expert_coverage_score: int
    velocity_score: int

    # Weighted contributions
    blast_radius_contribution: float = 0.0
    vulnerability_contribution: float = 0.0
    architecture_contribution: float = 0.0
    expert_coverage_contribution: float = 0.0
    velocity_contribution: float = 0.0

    @computed_field  # type: ignore[misc]
    @property
    def total_score(self) -> int:
        raw = (
            self.blast_radius_score * 0.35
            + self.vulnerability_score * 0.25
            + self.architecture_score * 0.20
            + self.expert_coverage_score * 0.15
            + self.velocity_score * 0.05
        )
        return min(100, round(raw))


class MergeRequestAnalysis(BaseModel):
    """Complete analysis result for a merge request."""

    mr_iid: int
    project_path: str
    mr_title: str = ""
    mr_web_url: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    analyzed_at: datetime = Field(default_factory=datetime.utcnow)

    blast_radius: BlastRadiusResult
    experts: ExpertFinderResult
    vulnerabilities: VulnerabilityResult
    architecture: ArchitectureResult
    pipeline_health: PipelineHealthResult
    risk_breakdown: RiskScoreBreakdown

    recommended_actions: list[str] = Field(default_factory=list)

    @property
    def risk_level(self) -> RiskLevel:
        return RiskLevel.from_score(self.risk_breakdown.total_score)

    def to_markdown_comment(self) -> str:
        """Generate a formatted GitLab MR comment."""
        score = self.risk_breakdown.total_score
        level = self.risk_level
        br = self.blast_radius
        vuln = self.vulnerabilities
        exp = self.experts

        lines = [
            f"## {level.emoji} Orbit Nexus Risk Assessment — Score: **{score}/100 ({level.value})**",
            "",
            "> Generated by [Orbit Nexus](https://gitlab.com/orbit-nexus/orbit-nexus) using "
            "[GitLab Orbit](https://docs.gitlab.com/orbit/) knowledge graph",
            "",
            "### 📊 Score Breakdown",
            "",
            "| Factor | Score | Weight | Contribution |",
            "|---|---|---|---|",
            f"| Blast Radius | {self.risk_breakdown.blast_radius_score}/100 | 35% | "
            f"+{self.risk_breakdown.blast_radius_contribution:.1f} |",
            f"| Vulnerability Exposure | {self.risk_breakdown.vulnerability_score}/100 | 25% | "
            f"+{self.risk_breakdown.vulnerability_contribution:.1f} |",
            f"| Architecture Impact | {self.risk_breakdown.architecture_score}/100 | 20% | "
            f"+{self.risk_breakdown.architecture_contribution:.1f} |",
            f"| Expert Coverage | {self.risk_breakdown.expert_coverage_score}/100 | 15% | "
            f"+{self.risk_breakdown.expert_coverage_contribution:.1f} |",
            f"| SDLC Velocity | {self.risk_breakdown.velocity_score}/100 | 5% | "
            f"+{self.risk_breakdown.velocity_contribution:.1f} |",
            "",
            "### 🔥 Blast Radius",
            "",
            f"**{br.direct_importer_count}** direct importers across "
            f"**{br.affected_project_count}** project(s)",
            "",
        ]

        if br.affected_projects:
            for proj in br.affected_projects[:5]:
                lines.append(f"- `{proj.full_path}`")
            if len(br.affected_projects) > 5:
                lines.append(f"- _...and {len(br.affected_projects) - 5} more_")
            lines.append("")

        lines += [
            "### 🔒 Vulnerabilities in Blast Radius",
            "",
        ]
        if vuln.critical_count + vuln.high_count == 0:
            lines.append("✅ No critical or high vulnerabilities found in blast radius")
        else:
            if vuln.critical_count:
                lines.append(f"- 🚨 **{vuln.critical_count} CRITICAL** vulnerabilities")
            if vuln.high_count:
                lines.append(f"- ⚠️ **{vuln.high_count} HIGH** vulnerabilities")
            for v in vuln.vulnerabilities[:3]:
                lines.append(f"  - `{v.title}` ({v.severity.upper()}) in `{v.project_path}`")
        lines.append("")

        lines += [
            "### 👥 Suggested Reviewers",
            "",
        ]
        if exp.experts:
            for i, e in enumerate(exp.experts[:3], 1):
                days = f", last active {e.last_contribution_days}d ago" if e.last_contribution_days else ""
                lines.append(
                    f"{i}. `@{e.user.username}` — score: {e.composite_score:.0f}/100"
                    f" ({e.merged_mrs_in_area} MRs in area{days})"
                )
        else:
            lines.append("⚠️ No clear experts identified — potential knowledge silo risk")
        lines.append("")

        if self.recommended_actions:
            lines += [
                "### 📋 Recommended Actions",
                "",
            ]
            priority_emojis = {0: "⚠️", 1: "📋", 2: "💡", 3: "📝"}
            for i, action in enumerate(self.recommended_actions):
                emoji = priority_emojis.get(i, "•")
                lines.append(f"{emoji} {action}")
            lines.append("")

        lines.append(f"**Merge Decision**: **{level.merge_strategy}**")
        lines.append("")
        lines.append(
            "<sub>Powered by [Orbit Nexus](https://gitlab.com/orbit-nexus/orbit-nexus) "
            "| [Orbit Docs](https://docs.gitlab.com/orbit/)</sub>"
        )

        return "\n".join(lines)


# ─── Configuration ────────────────────────────────────────────────────────────


class OrbitNexusConfig(BaseModel):
    """Runtime configuration for Orbit Nexus."""

    gitlab_token: str
    orbit_base_url: str = "https://gitlab.com"
    orbit_group: str = ""
    coupling_threshold: int = 20
    blast_radius_threshold: int = 10
    risk_score_threshold: int = 70
    demo_mode: bool = False
    local_mode: bool = False
    local_db_path: str = "~/.orbit/graph.duckdb"
    request_timeout: int = 30
    max_retries: int = 3
