from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentshield.agentguard.config import Settings
from agentshield.agentguard.detection_core.api import create_app


def test_standalone_api_exposes_health_and_plans_v2_routes(tmp_path: Path) -> None:
    settings = Settings(
        environment="test",
        plans_v2_database_path=tmp_path / "plans-v2.db",
        plans_v2_staging_dir=tmp_path / "staging",
        plans_v2_workspace_dir=tmp_path / "workspaces",
        plans_v2_dynamic_workspace_dir=tmp_path / "dynamic",
        plans_v2_dynamic_evidence_dir=tmp_path / "evidence",
    )

    with TestClient(create_app(settings)) as client:
        assert client.get("/health").json() == {"status": "ok"}
        assert client.get("/health/ready").json() == {
            "status": "ready",
            "plans_v2": "ready",
        }
        paths = client.get("/openapi.json").json()["paths"]

    assert "/api/v1/scan/skill/upload" in paths
    assert "/api/v1/scan/mcp/source/upload" in paths
    assert "/api/v1/tasks/{task_id}/report" in paths
    assert "/api/v1/dynamic-candidates/{candidate_id}/authorize" not in paths
    assert "/api/v1/skill-dynamic-candidates/{candidate_id}/authorize" in paths
