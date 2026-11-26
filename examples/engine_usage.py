"""Example: Using the Orbit Nexus Engine directly in Python code."""

import asyncio
import json

from orbit_nexus.engine import OrbitNexusEngine
from orbit_nexus.models import OrbitNexusConfig, RiskLevel


async def demo_analysis() -> None:
    """Run a complete demo MR analysis using fixture data (no Orbit Remote needed)."""

    config = OrbitNexusConfig(
        gitlab_token="",
        orbit_base_url="https://gitlab.com",
        orbit_group="acme",
        demo_mode=True,          # use realistic fixture data
        risk_score_threshold=70,
        coupling_threshold=20,
    )

    engine = OrbitNexusEngine(config)

    print("Running Orbit Nexus analysis...")
    result = await engine.analyze_mr(
        project_path="acme/payments-service",
        mr_iid=42,
        changed_files=[
            "src/payments/checkout.py",
            "src/payments/cart.py",
            "src/payments/auth.py",
        ],
        mr_title="feat: redesign checkout flow for performance",
    )

    # ── Summary ───────────────────────────────────────────────────────────────
    risk = result.risk_level
    score = result.risk_breakdown.total_score
    print(f"\nRisk: {risk.value.upper()} ({score}/100)")
    print(f"Merge strategy: {risk.merge_strategy}")

    # ── Score breakdown ───────────────────────────────────────────────────────
    rb = result.risk_breakdown
    print("\nScore breakdown:")
    print(f"  Blast radius:      {rb.blast_radius_score:3d}/100  ({rb.blast_radius_contribution:.1f} pts)")
    print(f"  Vulnerabilities:   {rb.vulnerability_score:3d}/100  ({rb.vulnerability_contribution:.1f} pts)")
    print(f"  Architecture:      {rb.architecture_score:3d}/100  ({rb.architecture_contribution:.1f} pts)")
    print(f"  Expert coverage:   {rb.expert_coverage_score:3d}/100  ({rb.expert_coverage_contribution:.1f} pts)")
    print(f"  Pipeline velocity: {rb.velocity_score:3d}/100  ({rb.velocity_contribution:.1f} pts)")

    # ── Blast radius ─────────────────────────────────────────────────────────
    br = result.blast_radius
    print(f"\nBlast radius: {br.direct_importer_count} direct importers, "
          f"{len(br.affected_projects)} projects affected")

    # ── Top experts ──────────────────────────────────────────────────────────
    if result.experts.experts:
        print("\nTop experts:")
        for exp in result.experts.experts[:3]:
            print(f"  @{exp.user.username} — composite score {exp.composite_score:.2f}")

    # ── Vulnerabilities ──────────────────────────────────────────────────────
    if result.vulnerabilities.critical_count or result.vulnerabilities.high_count:
        print(f"\nVulnerabilities: {result.vulnerabilities.critical_count} critical, "
              f"{result.vulnerabilities.high_count} high")

    # ── Recommendations ───────────────────────────────────────────────────────
    if result.recommended_actions:
        print("\nRecommendations:")
        for rec in result.recommended_actions:
            safe = rec.encode("ascii", errors="replace").decode("ascii")
            print(f"  - {safe}")

    # ── Full JSON output ──────────────────────────────────────────────────────
    print("\n--- Full JSON ---")
    print(json.dumps(result.model_dump(), indent=2, default=str))


async def generate_mr_comment() -> None:
    """Generate a GitLab MR comment in Markdown format."""

    config = OrbitNexusConfig(
        gitlab_token="",
        orbit_group="acme",
        demo_mode=True,
    )
    engine = OrbitNexusEngine(config)
    result = await engine.analyze_mr(
        project_path="acme/backend",
        mr_iid=7,
        changed_files=["src/api/users.py", "src/db/models.py"],
        mr_title="refactor: split user model",
    )

    comment = result.to_markdown_comment()
    print(comment)


if __name__ == "__main__":
    print("=== Demo Analysis ===")
    asyncio.run(demo_analysis())

    print("\n\n=== MR Comment ===")
    asyncio.run(generate_mr_comment())
