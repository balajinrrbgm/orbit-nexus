"""Orbit Nexus CLI — rich terminal interface for merge intelligence analysis."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import click
from rich import print as rprint
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from orbit_nexus.engine import OrbitNexusEngine
from orbit_nexus.models import MergeRequestAnalysis, OrbitNexusConfig, RiskLevel
from orbit_nexus.settings import get_settings

console = Console()

BANNER = """[bold blue]
  ╔═══════════════════════════════════════════╗
  ║       🌌  ORBIT NEXUS  v1.0.0             ║
  ║  Predictive Merge Intelligence            ║
  ║  Powered by GitLab Orbit                  ║
  ╚═══════════════════════════════════════════╝[/bold blue]
"""


# ─── Main CLI Group ───────────────────────────────────────────────────────────


@click.group()
@click.version_option("1.0.0", prog_name="orbit-nexus")
@click.option("--debug", is_flag=True, help="Enable debug logging.")
@click.pass_context
def main(ctx: click.Context, debug: bool) -> None:
    """
    Orbit Nexus — Predictive Merge Intelligence & Architecture Drift Detection.

    Powered by GitLab Orbit knowledge graph.
    """
    import logging

    if debug:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.WARNING)
    ctx.ensure_object(dict)


# ─── analyze ─────────────────────────────────────────────────────────────────


@main.command("analyze")
@click.option("--project", "-p", required=False, help="GitLab project path (group/project).")
@click.option("--mr", "-m", type=int, required=False, help="Merge request IID.")
@click.option(
    "--files",
    "-f",
    multiple=True,
    help="Explicitly specify changed files (repeatable).",
)
@click.option("--group", "-g", help="Override Orbit group path.")
@click.option("--format", "output_format", default="terminal", type=click.Choice(["terminal", "json", "markdown", "comment"]), help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Write output to file.")
@click.option("--demo", is_flag=True, help="Use demo/fixture data (no Orbit Remote needed).")
@click.option("--local", is_flag=True, help="Use Orbit Local (DuckDB) instead of Remote.")
@click.option("--post-to-mr", is_flag=True, help="Post analysis as MR comment (requires --mr).")
def analyze(
    project: str | None,
    mr: int | None,
    files: tuple[str, ...],
    group: str | None,
    output_format: str,
    output: str | None,
    demo: bool,
    local: bool,
    post_to_mr: bool,
) -> None:
    """
    Analyze a merge request for risk, blast radius, and expert routing.

    Examples:

    \b
    # Analyze MR #42 in a project
    orbit-nexus analyze --project acme/payments --mr 42

    \b
    # Demo mode (no Orbit Remote required)
    orbit-nexus analyze --project acme/payments --mr 42 --demo

    \b
    # Use local Orbit index
    orbit-nexus analyze --files src/auth.py --local

    \b
    # Output JSON for CI/CD integration
    orbit-nexus analyze --project acme/payments --mr 42 --format json --output report.json
    """
    if output_format == "terminal":
        console.print(BANNER)

    settings = get_settings()
    if demo:
        settings.demo_mode = True
    if local:
        settings.local_mode = True
    if group:
        settings.orbit_group = group

    config = settings.to_config()

    # If no project/mr given and no files, check if we're in a GitLab CI context
    project_path = project or _detect_project_from_env()
    mr_iid = mr or _detect_mr_from_env()
    changed_files = list(files) or _detect_changed_files_from_env()

    if not project_path:
        console.print("[red]Error: --project is required.[/red]")
        console.print("  Set GITLAB_PROJECT_PATH or use --project acme/my-project")
        sys.exit(1)

    if not changed_files and mr_iid:
        # Fetch changed files from GitLab API
        changed_files = asyncio.run(_fetch_mr_files(config, project_path, mr_iid))

    if not changed_files:
        console.print("[yellow]Warning: No changed files detected. Using project root.[/yellow]")
        changed_files = ["src/"]

    result = asyncio.run(
        _run_analysis(config, project_path, mr_iid or 0, changed_files)
    )

    # Render output
    rendered = _render(result, output_format)

    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        console.print(f"[green]Report written to {output}[/green]")
    elif output_format != "terminal":
        print(rendered)
    else:
        _print_rich_result(result)

    if post_to_mr and mr_iid and project_path:
        asyncio.run(_post_comment(config, project_path, mr_iid, result))


# ─── blast-radius ─────────────────────────────────────────────────────────────


@main.command("blast-radius")
@click.option("--file", "-f", "file_path", required=True, help="File path to analyze.")
@click.option("--group", "-g", required=False, help="GitLab group path.")
@click.option("--demo", is_flag=True, help="Use demo data.")
def blast_radius(file_path: str, group: str | None, demo: bool) -> None:
    """Show the full blast radius for a given file."""
    console.print(BANNER)
    settings = get_settings()
    if demo:
        settings.demo_mode = True
    if group:
        settings.orbit_group = group

    config = settings.to_config()
    group_path = config.orbit_group or "acme"

    with Progress(SpinnerColumn(), TextColumn("[bold blue]{task.description}"), console=console) as progress:
        task = progress.add_task("Querying Orbit knowledge graph...", total=None)
        result = asyncio.run(_run_blast_radius(config, group_path, [file_path]))
        progress.update(task, completed=True)

    table = Table(title=f"Blast Radius: {file_path}", show_header=True)
    table.add_column("Importing File", style="cyan")
    table.add_column("Import Path", style="yellow")
    table.add_column("Symbol", style="green")

    for imp in result.direct_importers[:30]:
        table.add_row(imp.file_path, imp.import_path, imp.identifier_name or "—")

    console.print(table)
    console.print(
        f"\n[bold]Affected Projects ({len(result.affected_projects)}):[/bold]"
    )
    for proj in result.affected_projects:
        console.print(f"  • [cyan]{proj.full_path}[/cyan]")

    console.print(
        f"\n[bold]Blast Radius Score:[/bold] "
        f"[{'red' if result.blast_radius_score > 60 else 'yellow'}]{result.blast_radius_score}/100[/]"
    )


# ─── arch-check ──────────────────────────────────────────────────────────────


@main.command("arch-check")
@click.option("--group", "-g", required=False, help="GitLab group path.")
@click.option("--project", "-p", required=False, help="Project path.")
@click.option("--demo", is_flag=True, help="Use demo data.")
@click.option("--format", "output_format", default="terminal", type=click.Choice(["terminal", "json"]))
def arch_check(group: str | None, project: str | None, demo: bool, output_format: str) -> None:
    """Detect architecture drift, coupling hotspots, and technical debt."""
    if output_format == "terminal":
        console.print(BANNER)

    settings = get_settings()
    if demo:
        settings.demo_mode = True

    config = settings.to_config()
    group_path = group or project or config.orbit_group or "acme"

    with Progress(SpinnerColumn(), TextColumn("[bold blue]{task.description}"), console=console) as progress:
        task = progress.add_task("Analyzing architecture...", total=None)
        result = asyncio.run(_run_arch_check(config, group_path))
        progress.update(task, completed=True)

    if output_format == "json":
        print(json.dumps({
            "health_score": result.health_score,
            "coupling_hotspots": [
                {
                    "name": h.definition_name,
                    "file": h.file_path,
                    "coupling": h.coupling_score,
                    "exceeded": h.is_threshold_exceeded,
                }
                for h in result.coupling_hotspots
            ],
        }, indent=2))
        return

    # Terminal output
    health_color = "green" if result.health_score >= 80 else "yellow" if result.health_score >= 60 else "red"
    console.print(
        Panel(
            f"[bold {health_color}]Architecture Health Score: {result.health_score}/100[/bold {health_color}]",
            title="🏗️ Architecture Check",
        )
    )

    if result.coupling_hotspots:
        table = Table(title="Coupling Hotspots", show_header=True)
        table.add_column("Symbol", style="cyan")
        table.add_column("File", style="yellow")
        table.add_column("Type", style="dim")
        table.add_column("Coupling Score", justify="right")
        table.add_column("Exceeded", justify="center")

        for h in result.coupling_hotspots[:15]:
            exceeded_str = "[red]YES ⚠[/red]" if h.is_threshold_exceeded else "[green]no[/green]"
            score_color = "red" if h.is_threshold_exceeded else "yellow"
            table.add_row(
                h.definition_name,
                h.file_path,
                h.kind or "—",
                f"[{score_color}]{h.coupling_score}[/]",
                exceeded_str,
            )
        console.print(table)


# ─── experts ─────────────────────────────────────────────────────────────────


@main.command("experts")
@click.option("--project", "-p", required=True, help="GitLab project path.")
@click.option("--group", "-g", required=False, help="GitLab group path.")
@click.option("--demo", is_flag=True, help="Use demo data.")
def experts(project: str, group: str | None, demo: bool) -> None:
    """Find the best experts and reviewers for a project."""
    console.print(BANNER)
    settings = get_settings()
    if demo:
        settings.demo_mode = True
    config = settings.to_config()
    group_path = group or config.orbit_group or project.rsplit("/", 1)[0]

    with Progress(SpinnerColumn(), TextColumn("[bold blue]{task.description}"), console=console) as progress:
        task = progress.add_task("Finding experts via Orbit...", total=None)
        result = asyncio.run(_run_experts(config, group_path, project))
        progress.update(task, completed=True)

    table = Table(title=f"Experts for {project}", show_header=True)
    table.add_column("Rank", justify="center", style="bold")
    table.add_column("Username", style="cyan")
    table.add_column("Name", style="white")
    table.add_column("Expert Score", justify="right")
    table.add_column("MRs in Area", justify="right")
    table.add_column("Last Active", justify="right")

    for i, e in enumerate(result.experts, 1):
        color = "green" if i == 1 else "yellow" if i == 2 else "white"
        days = f"{e.last_contribution_days}d ago" if e.last_contribution_days else "—"
        table.add_row(
            f"{i}",
            f"[@{e.user.username}]",
            e.user.name or "—",
            f"[{color}]{e.composite_score:.0f}/100[/]",
            str(e.merged_mrs_in_area),
            days,
        )
    console.print(table)

    if result.knowledge_silo_risk:
        console.print("\n[red]⚠ Knowledge silo risk detected — fewer than 2 active experts[/red]")


# ─── dashboard ───────────────────────────────────────────────────────────────


@main.command("dashboard")
@click.option("--port", default=8080, help="Port to serve the dashboard on.")
@click.option("--host", default="127.0.0.1", help="Host to bind to.")
@click.option("--group", "-g", required=False, help="GitLab group to analyze.")
@click.option("--demo", is_flag=True, default=True, help="Use demo data (default: true).")
def dashboard(port: int, host: str, group: str | None, demo: bool) -> None:
    """Launch the interactive Orbit Nexus architecture dashboard."""
    import subprocess

    console.print(BANNER)
    console.print(f"[bold green]Starting Orbit Nexus Dashboard on http://{host}:{port}[/bold green]")
    console.print("Press [bold]Ctrl+C[/bold] to stop.\n")

    # Start the FastAPI server
    import uvicorn

    from orbit_nexus.webhook import create_app

    settings = get_settings()
    if demo:
        settings.demo_mode = True
    if group:
        settings.orbit_group = group

    app = create_app(settings)
    uvicorn.run(app, host=host, port=port, log_level="warning")


# ─── serve ───────────────────────────────────────────────────────────────────


@main.command("serve")
@click.option("--port", default=8000, help="Port for the webhook server.")
@click.option("--host", default="0.0.0.0", help="Host to bind to.")
@click.option("--secret", envvar="WEBHOOK_SECRET", help="GitLab webhook secret token.")
def serve(port: int, host: str, secret: str | None) -> None:
    """Start the GitLab webhook server for automated MR analysis."""
    import uvicorn

    from orbit_nexus.webhook import create_app

    settings = get_settings()
    if secret:
        settings.webhook_secret = secret

    app = create_app(settings)
    console.print(f"[bold green]Orbit Nexus Webhook Server[/bold green]")
    console.print(f"Listening on http://{host}:{port}/webhook/gitlab")
    console.print(
        "\nConfigure your GitLab project webhook to send [bold]Merge Request events[/bold]"
        f" to:\n  [cyan]http://your-server:{port}/webhook/gitlab[/cyan]\n"
    )
    uvicorn.run(app, host=host, port=port)


# ─── Async helpers ────────────────────────────────────────────────────────────


async def _run_analysis(
    config: OrbitNexusConfig,
    project: str,
    mr_iid: int,
    files: list[str],
) -> MergeRequestAnalysis:
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        console=console,
    ) as progress:
        tasks = [
            progress.add_task("Querying blast radius...", total=None),
        ]
        engine = OrbitNexusEngine(config)
        result = await engine.analyze_mr(
            project_path=project,
            mr_iid=mr_iid,
            changed_files=files,
        )
        for t in tasks:
            progress.update(t, completed=True)
    return result


async def _run_blast_radius(config: OrbitNexusConfig, group: str, files: list[str]) -> Any:
    engine = OrbitNexusEngine(config)
    return await engine._analyze_blast_radius(group, files)


async def _run_arch_check(config: OrbitNexusConfig, group: str) -> Any:
    engine = OrbitNexusEngine(config)
    return await engine._check_architecture(group)


async def _run_experts(config: OrbitNexusConfig, group: str, project: str) -> Any:
    engine = OrbitNexusEngine(config)
    return await engine._find_experts(group, project)


async def _fetch_mr_files(
    config: OrbitNexusConfig, project_path: str, mr_iid: int
) -> list[str]:
    """Fetch changed files from GitLab REST API."""
    import httpx

    encoded = project_path.replace("/", "%2F")
    url = f"{config.orbit_base_url}/api/v4/projects/{encoded}/merge_requests/{mr_iid}/diffs"
    try:
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {config.gitlab_token}"},
            timeout=15,
        ) as client:
            resp = await client.get(url, params={"per_page": 100})
            resp.raise_for_status()
            diffs = resp.json()
            return [d["new_path"] for d in diffs if not d.get("deleted_file")]
    except Exception as e:
        logger.warning("Could not fetch MR files from GitLab API: %s", e)
        return []


async def _post_comment(
    config: OrbitNexusConfig,
    project_path: str,
    mr_iid: int,
    result: MergeRequestAnalysis,
) -> None:
    """Post analysis as a comment to a GitLab MR."""
    import httpx

    comment_body = result.to_markdown_comment()
    encoded = project_path.replace("/", "%2F")
    url = f"{config.orbit_base_url}/api/v4/projects/{encoded}/merge_requests/{mr_iid}/notes"

    try:
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {config.gitlab_token}"},
            timeout=15,
        ) as client:
            resp = await client.post(url, json={"body": comment_body})
            resp.raise_for_status()
            console.print("[green]✓ Analysis posted as MR comment[/green]")
    except Exception as e:
        console.print(f"[red]Failed to post comment: {e}[/red]")


# ─── Rendering helpers ────────────────────────────────────────────────────────


def _print_rich_result(result: MergeRequestAnalysis) -> None:
    """Print a beautiful rich terminal output for an MR analysis."""
    score = result.risk_breakdown.total_score
    level = result.risk_level
    color_map = {
        RiskLevel.MINIMAL: "green",
        RiskLevel.LOW: "yellow",
        RiskLevel.MEDIUM: "yellow",
        RiskLevel.HIGH: "red",
        RiskLevel.CRITICAL: "red bold",
    }
    color = color_map[level]

    # Risk score panel
    console.print(
        Panel(
            Text(
                f"Risk Score: {score}/100 — {level.value} {level.emoji}",
                style=color,
                justify="center",
            ),
            title=f"🌌 Orbit Nexus Analysis — MR !{result.mr_iid}",
            subtitle=result.project_path,
        )
    )

    # Score breakdown table
    breakdown_table = Table(title="Score Breakdown", show_header=True, min_width=60)
    breakdown_table.add_column("Factor", style="bold")
    breakdown_table.add_column("Score", justify="right")
    breakdown_table.add_column("Weight", justify="right", style="dim")
    breakdown_table.add_column("Contribution", justify="right")

    rb = result.risk_breakdown
    rows = [
        ("📏 Blast Radius", rb.blast_radius_score, "35%", rb.blast_radius_contribution),
        ("🔒 Vulnerability Exposure", rb.vulnerability_score, "25%", rb.vulnerability_contribution),
        ("🏗️ Architecture Impact", rb.architecture_score, "20%", rb.architecture_contribution),
        ("👥 Expert Coverage Risk", rb.expert_coverage_score, "15%", rb.expert_coverage_contribution),
        ("📈 SDLC Velocity", rb.velocity_score, "5%", rb.velocity_contribution),
    ]
    for label, s, w, c in rows:
        s_color = "red" if s >= 70 else "yellow" if s >= 40 else "green"
        breakdown_table.add_row(label, f"[{s_color}]{s}/100[/]", w, f"{c:.1f}")
    console.print(breakdown_table)

    # Blast radius
    br = result.blast_radius
    console.print(
        f"\n[bold]🔥 Blast Radius:[/bold] {br.direct_importer_count} direct importers "
        f"across {br.affected_project_count} project(s)"
    )
    for proj in br.affected_projects[:5]:
        console.print(f"  • [cyan]{proj.full_path}[/cyan]")

    # Vulnerabilities
    vuln = result.vulnerabilities
    console.print(f"\n[bold]🔒 Vulnerabilities:[/bold] ", end="")
    if vuln.critical_count + vuln.high_count == 0:
        console.print("[green]None found[/green]")
    else:
        parts = []
        if vuln.critical_count:
            parts.append(f"[red]{vuln.critical_count} CRITICAL[/red]")
        if vuln.high_count:
            parts.append(f"[yellow]{vuln.high_count} HIGH[/yellow]")
        console.print(", ".join(parts))

    # Experts
    exp = result.experts
    console.print(f"\n[bold]👥 Suggested Reviewers:[/bold]")
    if exp.experts:
        for i, e in enumerate(exp.experts[:3], 1):
            console.print(
                f"  {i}. [cyan]@{e.user.username}[/cyan] — "
                f"score {e.composite_score:.0f}/100, "
                f"{e.merged_mrs_in_area} MRs in area"
            )
    else:
        console.print("  [red]⚠ No experts found — knowledge silo risk[/red]")

    # Recommendations
    if result.recommended_actions:
        console.print(f"\n[bold]📋 Recommended Actions:[/bold]")
        for action in result.recommended_actions:
            console.print(f"  {action}")

    # Merge decision
    console.print(
        f"\n[bold]Merge Decision:[/bold] [{color}]{level.merge_strategy}[/{color}]"
    )
    console.print("\n[dim]Powered by GitLab Orbit • https://docs.gitlab.com/orbit/[/dim]")


def _render(result: MergeRequestAnalysis, fmt: str) -> str:
    if fmt == "json":
        return result.model_dump_json(indent=2)
    if fmt in ("markdown", "comment"):
        return result.to_markdown_comment()
    return ""  # terminal output handled separately


def _detect_project_from_env() -> str | None:
    import os
    return os.environ.get("CI_PROJECT_PATH") or os.environ.get("GITLAB_PROJECT_PATH")


def _detect_mr_from_env() -> int | None:
    import os
    val = os.environ.get("CI_MERGE_REQUEST_IID")
    return int(val) if val else None


def _detect_changed_files_from_env() -> list[str]:
    import os
    val = os.environ.get("ORBIT_NEXUS_CHANGED_FILES", "")
    return [f.strip() for f in val.split(",") if f.strip()]


import logging  # noqa: E402
logger = logging.getLogger(__name__)


if __name__ == "__main__":
    main()
