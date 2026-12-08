from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from agentshield.agentguard.security_pipeline.common.dependencies import MODULES
from agentshield.agentguard.security_pipeline.common.enums import ImplementationStatus, ModuleId
from agentshield.agentguard.security_pipeline.platform.api import create_router
from agentshield.agentguard.security_pipeline.platform.application.service import ScanApplicationService
from agentshield.agentguard.security_pipeline.platform.models import QueueName, ScanTask, StoredScanResult
from agentshield.agentguard.security_pipeline.platform.storage import InMemoryPlatformRepository
from agentshield.agentguard.tests.plans_v2.m09_helpers import skill_result

PACKAGE_ROOT = Path(__file__).resolve().parents[3]


class AcceptanceExecutor:
    def execute(self, task: ScanTask, profile: Any) -> StoredScanResult:
        return skill_result(task)


def _service() -> ScanApplicationService:
    from agentshield.agentguard.security_pipeline.platform.security import AuthorizationRegistry

    return ScanApplicationService(
        repository=InMemoryPlatformRepository(),
        authorizations=AuthorizationRegistry(),
        static_executor=AcceptanceExecutor(),
    )


def test_m09_and_m10_are_registered_complete() -> None:
    by_id = {item.module_id: item for item in MODULES}
    assert by_id[ModuleId.M09].status is ImplementationStatus.IMPLEMENTATION_COMPLETE
    assert by_id[ModuleId.M10].status is ImplementationStatus.IMPLEMENTATION_COMPLETE


def test_m09_physical_deliverables_exist_without_placeholder_scaffolds() -> None:
    root = PACKAGE_ROOT / "security_pipeline" / "platform"
    required = {
        root / "api/router.py",
        root / "api/schemas.py",
        root / "application/service.py",
        root / "application/queues.py",
        root / "application/gate.py",
        root / "storage/repositories/base.py",
        root / "storage/repositories/memory.py",
        root / "storage/repositories/sqlite.py",
        root / "storage/migrations/001_initial.sql",
        root / "reporting/reporters.py",
        root / "reporting/schema/scan-report.schema.json",
        root / "security.py",
    }
    assert all(path.is_file() and path.stat().st_size > 0 for path in required)
    assert not tuple(root.rglob(".gitkeep"))


def test_openapi_contains_every_required_scan_query_report_and_approval_route() -> None:
    app = FastAPI()
    app.include_router(create_router(_service()))
    paths = set(app.openapi()["paths"])
    assert {
        "/api/v1/scan/skill",
        "/api/v1/scan/mcp/source",
        "/api/v1/scan/mcp/remote",
        "/api/v1/tasks/{task_id}",
        "/api/v1/tasks/{task_id}/findings",
        "/api/v1/tasks/{task_id}/report",
        "/api/v1/baselines/{baseline_id}/approve",
    } <= paths


def test_api_layer_does_not_import_detection_scoring_or_database_implementation() -> None:
    api_root = PACKAGE_ROOT / "security_pipeline" / "platform" / "api"
    forbidden = {
        "agentshield.agentguard.security_pipeline.skill.detection",
        "agentshield.agentguard.security_pipeline.skill.risk_gate",
        "agentshield.agentguard.security_pipeline.mcp.source_detection",
        "agentshield.agentguard.security_pipeline.mcp.dynamic_detection",
        "agentshield.agentguard.security_pipeline.mcp.risk_gate",
        "sqlite3",
    }
    imports: set[str] = set()
    for path in api_root.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module)
    assert not any(
        imported == blocked or imported.startswith(f"{blocked}.")
        for imported in imports
        for blocked in forbidden
    )


def test_engines_do_not_depend_on_platform_api_or_storage() -> None:
    roots = (
        PACKAGE_ROOT / "security_pipeline" / "skill" / "detection",
        PACKAGE_ROOT / "security_pipeline" / "mcp" / "source_detection",
        PACKAGE_ROOT / "security_pipeline" / "mcp" / "dynamic_detection",
    )
    source = "\n".join(
        path.read_text(encoding="utf-8") for root in roots for path in root.glob("*.py")
    )
    assert "plans_v2.platform.api" not in source
    assert "plans_v2.platform.storage" not in source


def test_report_schema_covers_every_canonical_report_property() -> None:
    from agentshield.agentguard.security_pipeline.platform.models import ScanReport

    schema = json.loads(
        (
            PACKAGE_ROOT
            / "security_pipeline"
            / "platform"
            / "reporting"
            / "schema"
            / "scan-report.schema.json"
        ).read_text(encoding="utf-8")
    )
    assert set(ScanReport.model_fields) == set(schema["properties"])
    assert set(schema["required"]) == set(ScanReport.model_json_schema()["required"])
    assert schema["additionalProperties"] is False


def test_static_and_dynamic_execution_profiles_are_permission_separated() -> None:
    from agentshield.agentguard.security_pipeline.platform.application.queues import (
        DYNAMIC_WORKER,
        STATIC_WORKER,
    )

    assert STATIC_WORKER.queue is QueueName.STATIC
    assert DYNAMIC_WORKER.queue is QueueName.DYNAMIC
    assert not STATIC_WORKER.network_access
    assert DYNAMIC_WORKER.network_access
    assert not STATIC_WORKER.database_write
    assert not DYNAMIC_WORKER.database_write


def test_permission_retention_and_redaction_policies_are_documented() -> None:
    content = (PACKAGE_ROOT / "security_pipeline" / "platform" / "README.md").read_text(
        encoding="utf-8"
    )
    for role in (
        "report_reader",
        "scan_operator",
        "remote_scanner",
        "baseline_approver",
        "sensitive_evidence_reader",
    ):
        assert role in content
    assert "Retention defaults" in content
    assert "redacted before persistence" in content
