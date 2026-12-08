from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context.models import (
    AssetInventory,
    AssetKind,
    FileAsset,
    FileRole,
    InputSourceKind,
    McpRemoteContext,
    McpSourceContext,
    RemoteAuthorization,
    ResolvedInput,
    SkillContext,
    UnifiedInputContext,
)

HASH = "a" * 64
NOW = datetime(2026, 7, 20, tzinfo=UTC)


def _local_input(target_type: TargetType = TargetType.SKILL) -> ResolvedInput:
    return ResolvedInput(
        task_id="task-1",
        target_type=target_type,
        target_hash=HASH,
        source_kind=InputSourceKind.DIRECTORY,
        source_reference="source",
        rule_config_version="rules-1",
        isolated_root="/isolated/task",
    )


def test_resolved_input_enforces_local_remote_shape() -> None:
    with pytest.raises(ValidationError):
        ResolvedInput(
            task_id="task-1",
            target_type=TargetType.MCP_REMOTE,
            target_hash=HASH,
            source_kind=InputSourceKind.REMOTE,
            source_reference="https://mcp.example.test",
            rule_config_version="rules-1",
        )
    with pytest.raises(ValidationError):
        ResolvedInput.model_validate(
            {
                **_local_input().model_dump(),
                "normalized_url": "https://unexpected.invalid",
            }
        )


def test_file_asset_contract_rejects_noncanonical_relative_path() -> None:
    with pytest.raises(ValidationError):
        FileAsset(
            relative_path="../outside.py",
            size=1,
            content_hash=HASH,
            mime_type="text/x-python",
            asset_kind=AssetKind.SOURCE,
            language="python",
            role=FileRole.SOURCE,
            executable=False,
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"allowed_hosts": (), "allowed_ip_networks": ()},
        {"valid_from": NOW + timedelta(minutes=1), "valid_until": NOW},
    ],
)
def test_remote_authorization_requires_scope_and_positive_window(
    changes: dict[str, object],
) -> None:
    payload = {
        "authorization_id": "approval",
        "credential_reference": "secret://mcp/token",
        "allowed_hosts": ("mcp.example.test",),
        "valid_from": NOW,
        "valid_until": NOW + timedelta(minutes=1),
        **changes,
    }
    with pytest.raises(ValidationError):
        RemoteAuthorization.model_validate(payload)


def test_unified_context_requires_matching_target_specific_context() -> None:
    with pytest.raises(ValidationError):
        UnifiedInputContext(
            resolved_input=_local_input(),
            inventory=AssetInventory(target_hash=HASH, files=()),
        )


def test_public_m01_output_contracts_publish_json_schemas() -> None:
    contracts = (
        ResolvedInput,
        AssetInventory,
        SkillContext,
        McpSourceContext,
        McpRemoteContext,
    )
    expected_identity_fields = {
        ResolvedInput: "target_hash",
        AssetInventory: "files",
        SkillContext: "manifest_path",
        McpSourceContext: "tools",
        McpRemoteContext: "authorization_status",
    }
    for contract in contracts:
        properties = contract.model_json_schema()["properties"]
        assert expected_identity_fields[contract] in properties
