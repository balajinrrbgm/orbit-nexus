"""Pytest configuration and shared fixtures for Orbit Nexus tests."""

from __future__ import annotations

import pytest

from orbit_nexus.models import OrbitNexusConfig


@pytest.fixture
def demo_config() -> OrbitNexusConfig:
    """Return a demo-mode config for use in tests."""
    return OrbitNexusConfig(
        gitlab_token="glpat-test-token",
        orbit_base_url="https://gitlab.com",
        orbit_group="test-group",
        demo_mode=True,
    )


@pytest.fixture
def sample_changed_files() -> list[str]:
    return ["src/payments/checkout.py", "src/payments/cart.py"]


@pytest.fixture
def sample_project_path() -> str:
    return "acme/payments-service"
