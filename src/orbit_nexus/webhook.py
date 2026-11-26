"""FastAPI webhook server for automated GitLab MR analysis."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .engine import OrbitNexusEngine
from .models import MergeRequestAnalysis
from .settings import Settings

logger = logging.getLogger(__name__)


# ─── GitLab webhook payload models ───────────────────────────────────────────


class MergeRequestEventPayload(BaseModel):
    """Minimal GitLab Merge Request webhook event payload."""

    object_kind: str
    event_type: str | None = None
    project: dict[str, Any]
    object_attributes: dict[str, Any]
    changes: dict[str, Any] | None = None


# ─── App factory ─────────────────────────────────────────────────────────────


def create_app(settings: Settings) -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="Orbit Nexus",
        description="Predictive Merge Intelligence & Architecture Drift Detection",
        version="1.0.0",
        docs_url="/docs",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    # In-memory cache of recent analyses (last 100 MRs)
    _analysis_cache: dict[str, MergeRequestAnalysis] = {}

    @app.get("/", response_class=HTMLResponse)
    async def root() -> HTMLResponse:
        """Serve the interactive dashboard."""
        dashboard_path = Path(__file__).parent.parent.parent / "dashboard" / "index.html"
        if dashboard_path.exists():
            return HTMLResponse(content=dashboard_path.read_text(encoding="utf-8"))
        return HTMLResponse(content=_minimal_dashboard_html())

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": "1.0.0", "mode": "demo" if settings.demo_mode else "live"}

    @app.post("/webhook/gitlab")
    async def gitlab_webhook(
        request: Request, background_tasks: BackgroundTasks
    ) -> Response:
        """
        Receive GitLab webhook events and trigger MR analysis.

        Configure your GitLab project webhook to send Merge Request events here.
        Set the secret token in WEBHOOK_SECRET env var and in the GitLab webhook config.
        """
        # Verify webhook signature
        if settings.webhook_secret:
            signature = request.headers.get("X-Gitlab-Token", "")
            if not hmac.compare_digest(signature, settings.webhook_secret):
                raise HTTPException(status_code=401, detail="Invalid webhook token")

        body = await request.body()
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as e:
            raise HTTPException(status_code=400, detail=f"Invalid JSON: {e}") from e

        if payload.get("object_kind") != "merge_request":
            return Response(status_code=200, content="Ignored: not a merge_request event")

        action = payload.get("object_attributes", {}).get("action", "")
        if action not in ("open", "update", "reopen"):
            return Response(status_code=200, content=f"Ignored: action={action}")

        project_path = payload["project"]["path_with_namespace"]
        mr_iid = payload["object_attributes"]["iid"]
        mr_title = payload["object_attributes"].get("title", "")
        mr_url = payload["object_attributes"].get("url")
        changed_files = _extract_changed_files(payload)

        cache_key = f"{project_path}!{mr_iid}"

        background_tasks.add_task(
            _analyze_and_comment,
            settings=settings,
            project_path=project_path,
            mr_iid=mr_iid,
            mr_title=mr_title,
            mr_url=mr_url,
            changed_files=changed_files,
            cache=_analysis_cache,
            cache_key=cache_key,
        )

        return JSONResponse(
            status_code=202,
            content={"message": f"Analysis queued for {project_path}!{mr_iid}"},
        )

    @app.get("/api/analysis/{project_path:path}/mr/{mr_iid}")
    async def get_analysis(project_path: str, mr_iid: int) -> dict[str, Any]:
        """Retrieve cached analysis for a specific MR."""
        key = f"{project_path}!{mr_iid}"
        if key not in _analysis_cache:
            raise HTTPException(status_code=404, detail="Analysis not found. Trigger via webhook or POST /api/analyze")
        return _analysis_cache[key].model_dump()

    @app.post("/api/analyze")
    async def trigger_analysis(request: Request) -> dict[str, Any]:
        """Manually trigger an MR analysis (for testing or CI integration)."""
        body = await request.json()
        project_path = body.get("project")
        mr_iid = body.get("mr_iid", 0)
        changed_files = body.get("changed_files", ["src/"])
        demo = body.get("demo", settings.demo_mode)

        if not project_path:
            raise HTTPException(status_code=400, detail="project is required")

        cfg = settings.to_config()
        cfg.demo_mode = demo

        engine = OrbitNexusEngine(cfg)
        result = await engine.analyze_mr(
            project_path=project_path,
            mr_iid=mr_iid,
            changed_files=changed_files,
        )
        return result.model_dump()

    @app.get("/api/demo")
    async def demo_analysis() -> dict[str, Any]:
        """Return a complete demo analysis for showcase purposes."""
        demo_settings = settings.model_copy(update={"demo_mode": True})
        cfg = demo_settings.to_config()
        engine = OrbitNexusEngine(cfg)
        result = await engine.analyze_mr(
            project_path="acme/payments-service",
            mr_iid=142,
            changed_files=["src/payments/checkout.py", "src/payments/cart.py"],
            mr_title="feat: redesign checkout flow for performance",
            mr_web_url="https://gitlab.com/acme/payments-service/-/merge_requests/142",
        )
        return result.model_dump()

    @app.get("/api/arch-check")
    async def arch_check_endpoint(group: str | None = None, demo: bool = True) -> dict[str, Any]:
        """Run architecture drift analysis."""
        cfg = settings.to_config()
        cfg.demo_mode = demo
        group_path = group or cfg.orbit_group or "acme"
        engine = OrbitNexusEngine(cfg)
        result = await engine._check_architecture(group_path)
        return result.model_dump()

    return app


# ─── Background task helpers ──────────────────────────────────────────────────


async def _analyze_and_comment(
    settings: Settings,
    project_path: str,
    mr_iid: int,
    mr_title: str,
    mr_url: str | None,
    changed_files: list[str],
    cache: dict[str, MergeRequestAnalysis],
    cache_key: str,
) -> None:
    """Run analysis in the background and optionally post a comment to the MR."""
    import httpx

    try:
        cfg = settings.to_config()
        engine = OrbitNexusEngine(cfg)
        result = await engine.analyze_mr(
            project_path=project_path,
            mr_iid=mr_iid,
            changed_files=changed_files,
            mr_title=mr_title,
            mr_web_url=mr_url,
        )
        cache[cache_key] = result
        # Keep cache bounded
        if len(cache) > 100:
            oldest_key = next(iter(cache))
            del cache[oldest_key]

        # Post comment to MR
        comment_body = result.to_markdown_comment()
        encoded = project_path.replace("/", "%2F")
        comment_url = f"{cfg.orbit_base_url}/api/v4/projects/{encoded}/merge_requests/{mr_iid}/notes"
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {cfg.gitlab_token}"},
            timeout=15,
        ) as client:
            resp = await client.post(comment_url, json={"body": comment_body})
            resp.raise_for_status()
            logger.info("Posted analysis comment to %s!%d", project_path, mr_iid)
    except Exception as e:
        logger.error("Analysis background task failed: %s", e)


def _extract_changed_files(payload: dict[str, Any]) -> list[str]:
    """Extract changed file paths from a GitLab webhook payload."""
    # GitLab doesn't include diffs in the webhook payload.
    # We use the list of changed paths from the object_attributes if available.
    changes = payload.get("changes", {})
    # Fallback: use project source_branch or default to root
    return changes.get("source_branch", {}).get("current", ["src/"])  # type: ignore[return-value]


def _minimal_dashboard_html() -> str:
    """Minimal HTML page when the full dashboard isn't available."""
    return """<!DOCTYPE html>
<html>
<head>
  <title>Orbit Nexus Dashboard</title>
  <style>
    body { font-family: system-ui; background: #0f0f1a; color: #e0e0ff; margin: 0; padding: 40px; }
    h1 { color: #7c3aed; }
    .card { background: #1a1a2e; border-radius: 12px; padding: 20px; margin: 20px 0; }
    a { color: #818cf8; }
  </style>
</head>
<body>
  <h1>🌌 Orbit Nexus</h1>
  <div class="card">
    <h2>API Endpoints</h2>
    <ul>
      <li><a href="/api/demo">GET /api/demo</a> — Demo MR analysis</li>
      <li><a href="/api/arch-check">GET /api/arch-check?demo=true</a> — Architecture check</li>
      <li><a href="/docs">GET /docs</a> — OpenAPI documentation</li>
      <li>POST /api/analyze — Trigger MR analysis</li>
      <li>POST /webhook/gitlab — GitLab webhook receiver</li>
    </ul>
  </div>
</body>
</html>"""
