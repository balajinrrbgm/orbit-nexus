"""Settings management for Orbit Nexus."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Runtime settings loaded from environment variables or .env file.

    Configure via environment:
        GITLAB_TOKEN=glpat-xxxx
        ORBIT_GROUP=your-org
        ORBIT_BASE_URL=https://gitlab.com  (optional)
    """

    model_config = SettingsConfigDict(
        env_prefix="ORBIT_NEXUS_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # GitLab authentication
    gitlab_token: str = ""
    orbit_base_url: str = "https://gitlab.com"
    orbit_group: str = ""

    # Analysis thresholds
    coupling_threshold: int = 20
    blast_radius_threshold: int = 10
    risk_score_threshold: int = 70

    # Webhook server
    webhook_secret: str = ""
    webhook_port: int = 8000
    webhook_host: str = "0.0.0.0"  # noqa: S104

    # Mode flags
    demo_mode: bool = False
    local_mode: bool = False
    local_db_path: str = "~/.orbit/graph.duckdb"

    # HTTP client
    request_timeout: int = 30
    max_retries: int = 3

    def to_config(self) -> "OrbitNexusConfig":
        from .models import OrbitNexusConfig
        return OrbitNexusConfig(
            gitlab_token=self.gitlab_token,
            orbit_base_url=self.orbit_base_url,
            orbit_group=self.orbit_group,
            coupling_threshold=self.coupling_threshold,
            blast_radius_threshold=self.blast_radius_threshold,
            risk_score_threshold=self.risk_score_threshold,
            demo_mode=self.demo_mode,
            local_mode=self.local_mode,
            local_db_path=self.local_db_path,
            request_timeout=self.request_timeout,
            max_retries=self.max_retries,
        )


_settings: Settings | None = None


def get_settings() -> Settings:
    """Return cached settings singleton."""
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
