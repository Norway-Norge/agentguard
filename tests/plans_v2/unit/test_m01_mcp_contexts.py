from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context import (
    InputContextService,
    InputPolicy,
    InputRejected,
    InputRejectionReason,
    RemoteAuthorization,
    RemoteTargetRequest,
)
from agentshield.agentguard.security_pipeline.input_context.models import (
    McpObjectKind,
    ResolutionStatus,
)

NOW = datetime(2026, 7, 20, 4, 0, tzinfo=UTC)


def _request(
    *,
    url: str = "https://mcp.example.test/rpc",
    transport: str = "streamable_http",
    allowed_hosts: tuple[str, ...] = ("mcp.example.test",),
    valid_from: datetime = NOW - timedelta(hours=1),
    valid_until: datetime = NOW + timedelta(hours=1),
) -> RemoteTargetRequest:
    return RemoteTargetRequest(
        url=url,
        transport=transport,
        authorization=RemoteAuthorization(
            authorization_id="approval-42",
            credential_reference="vault://mcp/credential",
            header_references={"Authorization": "vault://mcp/header"},
            allowed_hosts=allowed_hosts,
            valid_from=valid_from,
            valid_until=valid_until,
        ),
        threat_profile="mcp-safe-probe-v1",
        call_budget=8,
        safe_mode=True,
        execution_policy_reference="policy://dynamic/minimal",
    )


def test_fastmcp_objects_handlers_schema_and_capabilities_are_linked(
    tmp_path: Path, mcp_source: Path
) -> None:
    context = InputContextService().prepare_local(
        mcp_source,
        tmp_path / "tasks",
        target_type=TargetType.MCP_SOURCE,
        rule_config_version="rules-1",
    )
    assert context.mcp_source is not None
    assert "fastmcp" in context.mcp_source.frameworks
    assert {item.kind for item in context.mcp_source.objects} == {
        McpObjectKind.TOOL,
        McpObjectKind.RESOURCE,
        McpObjectKind.PROMPT,
    }
    lookup = next(item for item in context.mcp_source.tools if item.name == "lookup")
    assert lookup.handler_symbol == "lookup"
    assert lookup.resolution_status is ResolutionStatus.RESOLVED
    assert lookup.input_schema["properties"] == {
        "item_id": {"type": "string"},
        "limit": {"type": "integer"},
    }
    assert lookup.input_schema["required"] == ["item_id"]
    assert lookup.defaults == {"limit": 10}
    assert lookup.output_schema == {"type": "object"}
    assert lookup.annotations == {"readOnlyHint": True}
    assert lookup.declared_side_effects == ()
    capabilities = {
        item.handler_symbol: set(item.capabilities)
        for item in context.mcp_source.handler_capabilities
    }
    assert capabilities["lookup"] == {"network_access"}
    assert {"shell_execution", "process_control"}.issubset(capabilities["execute_task"])


def test_missing_mcp_handler_is_explicitly_unresolved(tmp_path: Path, mcp_source: Path) -> None:
    context = InputContextService().prepare_local(
        mcp_source,
        tmp_path / "tasks",
        target_type=TargetType.MCP_SOURCE,
        rule_config_version="rules-1",
    )
    assert context.mcp_source is not None
    unresolved = next(item for item in context.mcp_source.tools if item.name == "unresolved_tool")
    assert unresolved.handler_symbol == "missing_handler"
    assert unresolved.resolution_status is ResolutionStatus.UNRESOLVED


def test_mcp_server_configuration_is_extracted(tmp_path: Path, mcp_source: Path) -> None:
    context = InputContextService().prepare_local(
        mcp_source,
        tmp_path / "tasks",
        target_type=TargetType.MCP_SOURCE,
        rule_config_version="rules-1",
    )
    assert context.mcp_source is not None
    configuration = context.mcp_source.server_configurations[0]
    assert configuration.server_name == "catalog"
    assert configuration.command == "python"
    assert configuration.args == ("server.py",)


def test_authorized_remote_context_is_normalized_and_contains_only_references() -> None:
    service = InputContextService(dns_resolver=lambda _: ("203.0.113.10",))
    context, validation = service.prepare_remote(
        _request(url="HTTPS://MCP.EXAMPLE.TEST:443/rpc?b=2&a=1"),
        rule_config_version="rules-1",
        now=NOW,
    )
    assert context.resolved_input.target_type is TargetType.MCP_REMOTE
    assert validation.normalized_url == "https://mcp.example.test/rpc?a=1&b=2"
    assert validation.scheme == "https"
    assert validation.host == "mcp.example.test"
    assert validation.port == 443
    assert validation.transport == "streamable_http"
    assert context.mcp_remote is not None
    assert context.mcp_remote.authorization_status.value == "authorized"
    serialized = json.dumps(context.model_dump(mode="json"), sort_keys=True)
    assert "vault://mcp/credential" in serialized
    assert "vault://mcp/header" in serialized
    assert "Bearer " not in serialized


def test_unauthorized_public_target_is_blocked_before_dynamic_scan() -> None:
    service = InputContextService(dns_resolver=lambda _: ("93.184.216.34",))
    with pytest.raises(InputRejected) as raised:
        service.prepare_remote(
            _request(allowed_hosts=("other.example.test",)),
            rule_config_version="rules-1",
            now=NOW,
        )
    assert raised.value.reason is InputRejectionReason.AUTHORIZATION_SCOPE_MISMATCH


def test_remote_ip_network_scope_can_authorize_literal_target() -> None:
    authorization = RemoteAuthorization(
        authorization_id="approval-network",
        credential_reference="secret://mcp/key",
        allowed_hosts=("unused.example.test",),
        allowed_ip_networks=("192.0.2.0/24",),
        valid_from=NOW - timedelta(minutes=1),
        valid_until=NOW + timedelta(minutes=1),
    )
    request = _request(url="https://192.0.2.8/rpc").model_copy(
        update={"authorization": authorization}
    )
    context, _ = InputContextService(dns_resolver=lambda host: (host,)).prepare_remote(
        request, rule_config_version="rules-1", now=NOW
    )
    assert context.mcp_remote is not None
    assert context.mcp_remote.resolved_ips == ("192.0.2.8",)


def test_dns_address_and_authorized_path_must_stay_in_scope() -> None:
    authorization = RemoteAuthorization(
        authorization_id="approval-scoped",
        credential_reference="secret://mcp/key",
        allowed_hosts=("mcp.example.test",),
        allowed_ip_networks=("192.0.2.0/24",),
        allowed_path_prefixes=("/approved",),
        valid_from=NOW - timedelta(minutes=1),
        valid_until=NOW + timedelta(minutes=1),
    )
    for url, resolved_ip in (
        ("https://mcp.example.test/approved/rpc", "198.51.100.8"),
        ("https://mcp.example.test/not-approved", "192.0.2.8"),
    ):
        service = InputContextService(dns_resolver=lambda _, ip=resolved_ip: (ip,))
        with pytest.raises(InputRejected) as raised:
            service.prepare_remote(
                _request(url=url).model_copy(update={"authorization": authorization}),
                rule_config_version="rules-1",
                now=NOW,
            )
        assert raised.value.reason is InputRejectionReason.AUTHORIZATION_SCOPE_MISMATCH


def test_remote_target_hash_is_independent_of_authorization_reference() -> None:
    service = InputContextService(dns_resolver=lambda _: ("203.0.113.10",))
    first, _ = service.prepare_remote(_request(), rule_config_version="rules-1", now=NOW)
    changed_authorization = _request().authorization.model_copy(
        update={
            "authorization_id": "approval-99",
            "credential_reference": "secret://rotated/key",
            "header_references": {},
        }
    )
    second, _ = service.prepare_remote(
        _request().model_copy(update={"authorization": changed_authorization}),
        rule_config_version="rules-2",
        now=NOW,
    )
    assert first.resolved_input.target_hash == second.resolved_input.target_hash


@pytest.mark.parametrize(
    ("remote_request", "reason"),
    [
        (
            _request(url="http://mcp.example.test/rpc"),
            InputRejectionReason.UNSUPPORTED_PROTOCOL,
        ),
        (
            _request(transport="stdio"),
            InputRejectionReason.UNSUPPORTED_TRANSPORT,
        ),
        (
            _request(valid_from=NOW + timedelta(minutes=1)),
            InputRejectionReason.AUTHORIZATION_WINDOW_CLOSED,
        ),
        (
            _request(url="https://user:password@mcp.example.test/rpc"),
            InputRejectionReason.SENSITIVE_URL_COMPONENT,
        ),
        (
            _request(url="https://mcp.example.test/rpc?token=secret"),
            InputRejectionReason.SENSITIVE_URL_COMPONENT,
        ),
    ],
)
def test_remote_policy_rejections_are_explicit(
    remote_request: RemoteTargetRequest, reason: InputRejectionReason
) -> None:
    service = InputContextService(
        InputPolicy(),
        dns_resolver=lambda _: ("203.0.113.10",),
    )
    with pytest.raises(InputRejected) as raised:
        service.prepare_remote(remote_request, rule_config_version="rules-1", now=NOW)
    assert raised.value.reason is reason


def test_dns_failure_is_explicit() -> None:
    def fail(_: str) -> tuple[str, ...]:
        raise OSError("unavailable")

    with pytest.raises(InputRejected) as raised:
        InputContextService(dns_resolver=fail).prepare_remote(
            _request(), rule_config_version="rules-1", now=NOW
        )
    assert raised.value.reason is InputRejectionReason.DNS_RESOLUTION_FAILED


def test_raw_header_values_are_rejected_by_contract() -> None:
    with pytest.raises(ValidationError):
        RemoteAuthorization(
            authorization_id="approval",
            credential_reference="vault://mcp/key",
            header_references={"Authorization": "Bearer actual-secret"},
            allowed_hosts=("mcp.example.test",),
            valid_from=NOW,
            valid_until=NOW + timedelta(minutes=1),
        )
