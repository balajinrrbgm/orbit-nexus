"""Integration tests for the FastAPI webhook server."""

from __future__ import annotations

import json
import pytest
from fastapi.testclient import TestClient

from orbit_nexus.settings import Settings
from orbit_nexus.webhook import create_app


@pytest.fixture
def client():
    settings = Settings(
        gitlab_token="test-token",
        orbit_group="test-group",
        demo_mode=True,
    )
    app = create_app(settings)
    return TestClient(app)


class TestHealthEndpoint:
    def test_health_ok(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert "version" in data

    def test_health_shows_demo_mode(self, client):
        resp = client.get("/health")
        data = resp.json()
        assert data["mode"] == "demo"


class TestDemoEndpoint:
    def test_demo_returns_analysis(self, client):
        resp = client.get("/api/demo")
        assert resp.status_code == 200
        data = resp.json()
        assert "mr_iid" in data
        assert "risk_breakdown" in data
        assert "blast_radius" in data
        assert "experts" in data
        assert "vulnerabilities" in data

    def test_demo_risk_score_in_range(self, client):
        resp = client.get("/api/demo")
        data = resp.json()
        score = data["risk_breakdown"]["total_score"]
        assert 0 <= score <= 100


class TestAnalyzeEndpoint:
    def test_analyze_with_demo_mode(self, client):
        resp = client.post("/api/analyze", json={
            "project": "acme/test-project",
            "mr_iid": 99,
            "changed_files": ["src/main.py"],
            "demo": True,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["project_path"] == "acme/test-project"
        assert data["mr_iid"] == 99

    def test_analyze_requires_project(self, client):
        resp = client.post("/api/analyze", json={"mr_iid": 1})
        assert resp.status_code == 400

    def test_analyze_returns_risk_breakdown(self, client):
        resp = client.post("/api/analyze", json={
            "project": "acme/test",
            "changed_files": ["src/auth.py"],
            "demo": True,
        })
        data = resp.json()
        assert "risk_breakdown" in data
        rb = data["risk_breakdown"]
        assert "total_score" in rb
        assert "blast_radius_score" in rb


class TestWebhookEndpoint:
    def test_non_mr_event_is_ignored(self, client):
        payload = {"object_kind": "push", "project": {}, "object_attributes": {}}
        resp = client.post(
            "/webhook/gitlab",
            json=payload,
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 200
        assert "Ignored" in resp.text

    def test_mr_close_is_ignored(self, client):
        payload = {
            "object_kind": "merge_request",
            "project": {"path_with_namespace": "acme/test"},
            "object_attributes": {"action": "close", "iid": 1, "title": "test"},
        }
        resp = client.post("/webhook/gitlab", json=payload)
        assert resp.status_code == 200
        assert "Ignored" in resp.text

    def test_invalid_json_returns_400(self, client):
        resp = client.post(
            "/webhook/gitlab",
            content=b"not-json",
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 400

    def test_mr_open_event_accepted(self, client):
        payload = {
            "object_kind": "merge_request",
            "project": {"path_with_namespace": "acme/payments"},
            "object_attributes": {
                "action": "open",
                "iid": 42,
                "title": "feat: add checkout",
                "url": "https://gitlab.com/acme/payments/-/merge_requests/42",
            },
        }
        resp = client.post("/webhook/gitlab", json=payload)
        # Should return 202 Accepted (analysis runs in background)
        assert resp.status_code == 202


class TestArchCheckEndpoint:
    def test_arch_check_returns_hotspots(self, client):
        resp = client.get("/api/arch-check?demo=true")
        assert resp.status_code == 200
        data = resp.json()
        assert "coupling_hotspots" in data
        assert "health_score" in data

    def test_arch_health_score_in_range(self, client):
        resp = client.get("/api/arch-check?demo=true")
        data = resp.json()
        assert 0 <= data["health_score"] <= 100
