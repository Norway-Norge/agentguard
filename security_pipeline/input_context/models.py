"""Public M01 contracts for normalized scan inputs and analysis context."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue, UtcDatetime
from agentshield.agentguard.security_pipeline.common.enums import AnalysisOutcomeStatus, TargetType

Sha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


def _validate_relative_path(value: str) -> str:
    normalized = value.replace("\\", "/")
    if (
        not normalized
        or normalized.startswith("/")
        or any(part in {"", ".", ".."} for part in normalized.split("/"))
    ):
        raise ValueError("path must be a canonical relative path")
    return normalized


RelativePath = Annotated[str, AfterValidator(_validate_relative_path)]


class InputSourceKind(StrEnum):
    DIRECTORY = "directory"
    ARCHIVE = "archive"
    SINGLE_SKILL = "single_skill"
    REMOTE = "remote"


class SkillInputNormalization(StrEnum):
    NONE = "none"
    SINGLE_MARKDOWN_ENTRY = "single_markdown_entry"
    SINGLE_YAML_CONFIGURATION = "single_yaml_configuration"


class InputRejectionReason(StrEnum):
    UNSUPPORTED_INPUT = "unsupported_input"
    UNSUPPORTED_ARCHIVE = "unsupported_archive"
    UNSUPPORTED_PROTOCOL = "unsupported_protocol"
    UNSUPPORTED_TRANSPORT = "unsupported_transport"
    PATH_TRAVERSAL = "path_traversal"
    ABSOLUTE_PATH = "absolute_path"
    SYMLINK_NOT_ALLOWED = "symlink_not_allowed"
    FILE_COUNT_LIMIT = "file_count_limit"
    FILE_SIZE_LIMIT = "file_size_limit"
    TOTAL_SIZE_LIMIT = "total_size_limit"
    DIRECTORY_DEPTH_LIMIT = "directory_depth_limit"
    DUPLICATE_PATH = "duplicate_path"
    AUTHORIZATION_REQUIRED = "authorization_required"
    AUTHORIZATION_SCOPE_MISMATCH = "authorization_scope_mismatch"
    AUTHORIZATION_WINDOW_CLOSED = "authorization_window_closed"
    DNS_RESOLUTION_FAILED = "dns_resolution_failed"
    SENSITIVE_URL_COMPONENT = "sensitive_url_component"


class FileRole(StrEnum):
    MANIFEST = "manifest"
    PRODUCTION_ENTRY = "production_entry"
    INSTALL_OR_HOOK = "install_or_hook"
    TEST = "test"
    EXAMPLE = "example"
    DOCUMENTATION = "documentation"
    CONFIGURATION = "configuration"
    SOURCE = "source"
    OTHER = "other"


class AssetKind(StrEnum):
    SOURCE = "source"
    CONFIGURATION = "configuration"
    DOCUMENT = "document"
    DEPENDENCY_MANIFEST = "dependency_manifest"
    LOCK_FILE = "lock_file"
    CONTAINER_BUILD = "container_build"
    SCRIPT = "script"
    OTHER = "other"


class EntryPointKind(StrEnum):
    PRODUCTION = "production"
    INSTALL = "install"
    STARTUP = "startup"
    PACKAGE_SCRIPT = "package_script"
    HOOK = "hook"


class McpObjectKind(StrEnum):
    TOOL = "tool"
    RESOURCE = "resource"
    PROMPT = "prompt"


class ResolutionStatus(StrEnum):
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"


class AuthorizationStatus(StrEnum):
    AUTHORIZED = "authorized"
    DENIED = "denied"


class InputPolicy(ContractModel):
    """M08-governed limits consumed before any analyzer sees content."""

    max_file_count: int = Field(default=10_000, ge=1)
    max_file_size: int = Field(default=20 * 1024 * 1024, ge=1)
    max_total_size: int = Field(default=200 * 1024 * 1024, ge=1)
    max_directory_depth: int = Field(default=20, ge=1)
    allowed_remote_schemes: tuple[str, ...] = ("https",)
    allowed_transports: tuple[str, ...] = ("streamable_http", "sse")


class ResolvedInput(ContractModel):
    task_id: str = Field(min_length=1)
    target_type: TargetType
    target_hash: Sha256
    source_kind: InputSourceKind
    source_reference: str = Field(min_length=1)
    rule_config_version: str = Field(min_length=1)
    isolated_root: str | None = None
    normalized_url: str | None = None
    transport: str | None = None
    authorization_reference: str | None = None
    authorization_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{12}$")
    skill_normalization: SkillInputNormalization = SkillInputNormalization.NONE
    original_skill_entry: RelativePath | None = None

    @model_validator(mode="after")
    def validate_local_or_remote_shape(self) -> ResolvedInput:
        if self.target_type is TargetType.MCP_REMOTE:
            if self.isolated_root is not None or not all(
                (self.normalized_url, self.transport, self.authorization_reference)
            ):
                raise ValueError(
                    "remote input requires URL, transport, and authorization reference"
                )
        elif self.isolated_root is None or any(
            (self.normalized_url, self.transport, self.authorization_reference)
        ):
            raise ValueError("local input requires only an isolated root")
        if self.skill_normalization is SkillInputNormalization.NONE:
            if self.original_skill_entry is not None:
                raise ValueError("non-normalized input cannot declare an original Skill entry")
        elif self.target_type is not TargetType.SKILL or self.original_skill_entry is None:
            raise ValueError("normalized Skill input requires its original entry path")
        return self


class FileAsset(ContractModel):
    relative_path: RelativePath
    size: int = Field(ge=0)
    content_hash: Sha256
    mime_type: str = Field(min_length=1)
    asset_kind: AssetKind
    language: str = Field(min_length=1)
    role: FileRole
    executable: bool


class DependencyAsset(ContractModel):
    ecosystem: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version_spec: str | None = None
    source_file: RelativePath
    scope: str = Field(default="runtime", min_length=1)
    source_line: int | None = Field(default=None, ge=1)
    requested_source: str | None = None
    resolved_version: str | None = None
    registry_url: str | None = None
    integrity: str | None = None
    direct: bool = False


class ExternalAsset(ContractModel):
    url: str = Field(min_length=1)
    source_file: RelativePath


class EntryPoint(ContractModel):
    entry_id: str = Field(min_length=1)
    relative_path: RelativePath
    kind: EntryPointKind
    command: str | None = None
    auto_triggered: bool = False


class AssetInventory(ContractModel):
    target_hash: Sha256
    files: tuple[FileAsset, ...]
    dependencies: tuple[DependencyAsset, ...] = ()
    external_assets: tuple[ExternalAsset, ...] = ()
    entry_points: tuple[EntryPoint, ...] = ()


class SkillTrigger(ContractModel):
    trigger: str = Field(min_length=1)
    auto_triggered: bool = False


class SkillEntryRelation(ContractModel):
    source: str = Field(min_length=1)
    destination: str = Field(min_length=1)
    relation: str = Field(min_length=1)
    auto_triggered: bool


class CapabilityObservation(ContractModel):
    capability: str = Field(min_length=1)
    relative_path: RelativePath
    line: int = Field(ge=1)
    handler_symbol: str | None = None


class SkillContext(ContractModel):
    target_hash: Sha256
    manifest_path: RelativePath
    name: str
    description: str
    complete: bool
    missing_fields: tuple[str, ...]
    triggers: tuple[SkillTrigger, ...]
    declared_permissions: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    instructions: tuple[str, ...]
    entry_points: tuple[EntryPoint, ...]
    entry_graph: tuple[SkillEntryRelation, ...]
    dependencies: tuple[DependencyAsset, ...]
    external_endpoints: tuple[str, ...]
    persistent_state: tuple[RelativePath, ...]
    observed_capabilities: tuple[str, ...]
    capability_observations: tuple[CapabilityObservation, ...] = ()


class RegisteredMcpObject(ContractModel):
    kind: McpObjectKind
    name: str = Field(min_length=1)
    description: str = ""
    handler_symbol: str | None = None
    source_file: RelativePath
    source_line: int = Field(ge=1)
    resolution_status: ResolutionStatus


class ToolDefinition(ContractModel):
    name: str = Field(min_length=1)
    description: str = ""
    input_schema: dict[str, JsonValue]
    output_schema: dict[str, JsonValue] | None = None
    annotations: dict[str, JsonValue] = Field(default_factory=dict)
    defaults: dict[str, JsonValue] = Field(default_factory=dict)
    declared_side_effects: tuple[str, ...] = ()
    handler_symbol: str | None = None
    source_file: RelativePath
    source_line: int = Field(ge=1)
    resolution_status: ResolutionStatus


class HandlerCapabilities(ContractModel):
    handler_symbol: str = Field(min_length=1)
    capabilities: tuple[str, ...]
    evidence_locations: tuple[str, ...]


class McpServerConfiguration(ContractModel):
    server_name: str = Field(min_length=1)
    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    source_file: RelativePath


class McpSourceContext(ContractModel):
    target_hash: Sha256
    frameworks: tuple[str, ...]
    languages: tuple[str, ...]
    objects: tuple[RegisteredMcpObject, ...]
    tools: tuple[ToolDefinition, ...]
    handler_capabilities: tuple[HandlerCapabilities, ...]
    server_configurations: tuple[McpServerConfiguration, ...]


class RemoteAuthorization(ContractModel):
    authorization_id: str = Field(min_length=1)
    credential_reference: str = Field(pattern=r"^(?:secret|vault|env)://.+")
    header_references: dict[str, str] = Field(default_factory=dict)
    allowed_hosts: tuple[str, ...] = ()
    allowed_ip_networks: tuple[str, ...] = ()
    allowed_path_prefixes: tuple[str, ...] = ("/",)
    valid_from: UtcDatetime
    valid_until: UtcDatetime

    @model_validator(mode="after")
    def validate_window_and_header_references(self) -> RemoteAuthorization:
        if self.valid_until <= self.valid_from:
            raise ValueError("authorization window must have positive duration")
        if not self.allowed_hosts and not self.allowed_ip_networks:
            raise ValueError("authorization requires an explicit host or IP network scope")
        if not self.allowed_path_prefixes or any(
            not item.startswith("/") for item in self.allowed_path_prefixes
        ):
            raise ValueError("authorization path prefixes must be absolute URL paths")
        if any(
            not value.startswith(("secret://", "vault://", "env://"))
            for value in self.header_references.values()
        ):
            raise ValueError("headers may contain credential references only")
        return self


class RemoteTargetRequest(ContractModel):
    url: str = Field(min_length=1)
    transport: str = Field(min_length=1)
    authorization: RemoteAuthorization
    threat_profile: str = Field(min_length=1)
    call_budget: int = Field(ge=1, le=10_000)
    safe_mode: bool = True
    execution_policy_reference: str = Field(min_length=1)


class TargetAuthorizationValidation(ContractModel):
    status: AuthorizationStatus
    normalized_url: str = Field(min_length=1)
    scheme: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int = Field(ge=1, le=65535)
    transport: str = Field(min_length=1)
    resolved_ips: tuple[str, ...]
    authorization_id: str = Field(min_length=1)
    checked_at: UtcDatetime
    reason: InputRejectionReason | None = None


class McpRemoteContext(ContractModel):
    target_hash: Sha256
    scheme: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int = Field(ge=1, le=65535)
    path: str = Field(min_length=1)
    transport: str = Field(min_length=1)
    authorization_id: str = Field(min_length=1)
    credential_reference: str = Field(min_length=1)
    header_references: dict[str, str]
    authorization_status: AuthorizationStatus
    resolved_ips: tuple[str, ...]
    threat_profile: str = Field(min_length=1)
    call_budget: int = Field(ge=1)
    safe_mode: bool
    execution_policy_reference: str = Field(min_length=1)
    test_window_start: UtcDatetime
    test_window_end: UtcDatetime


class UnifiedInputContext(ContractModel):
    resolved_input: ResolvedInput
    inventory: AssetInventory | None = None
    skill: SkillContext | None = None
    mcp_source: McpSourceContext | None = None
    mcp_remote: McpRemoteContext | None = None

    @model_validator(mode="after")
    def validate_target_context(self) -> UnifiedInputContext:
        expected = {
            TargetType.SKILL: (self.skill, self.inventory),
            TargetType.MCP_SOURCE: (self.mcp_source, self.inventory),
            TargetType.MCP_REMOTE: (self.mcp_remote,),
        }[self.resolved_input.target_type]
        if any(value is None for value in expected):
            raise ValueError("unified context is missing target-specific data")
        if sum(value is not None for value in (self.skill, self.mcp_source, self.mcp_remote)) != 1:
            raise ValueError("unified context must contain exactly one target-specific context")
        return self


class InputPreparationResult(ContractModel):
    """Explicitly distinguish analyzed input from input that was never scannable."""

    status: AnalysisOutcomeStatus
    context: UnifiedInputContext | None = None
    rejection_reason: InputRejectionReason | None = None
    error_message: str | None = None

    @model_validator(mode="after")
    def validate_result_shape(self) -> InputPreparationResult:
        if self.status is AnalysisOutcomeStatus.OK:
            if self.context is None or self.rejection_reason is not None:
                raise ValueError("OK input preparation requires context and no rejection")
        elif self.context is not None or self.rejection_reason is None:
            raise ValueError("rejected input preparation requires a reason and no context")
        return self
