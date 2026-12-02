"""Enumerations shared by version 1 contracts."""

from enum import StrEnum


class AssetType(StrEnum):
    AGENT = "agent"
    COMPONENT = "component"
    CONTAINER = "container"
    DEPENDENCY = "dependency"
    FRAMEWORK = "framework"
    IMAGE = "image"
    MCP_SERVER = "mcp_server"
    MODEL = "model"
    NETWORK = "network"
    PORT = "port"
    RESOURCE = "resource"
    SERVICE = "service"
    SKILL = "skill"
    TOOL = "tool"


class AgentConnectionMode(StrEnum):
    SDK = "sdk"
    LLM_PROXY = "llm_proxy"
    MCP_GATEWAY = "mcp_gateway"
    OTEL = "otel"
    RUNTIME_SENSOR = "runtime_sensor"


class DetectionLayer(StrEnum):
    FINGERPRINT = "fingerprint"
    TRAFFIC = "traffic"
    RUNTIME = "runtime"


class DecisionAction(StrEnum):
    ALLOW = "ALLOW"
    AUDIT = "AUDIT"
    PENDING = "PENDING"
    BLOCK = "BLOCK"
    REWRITE = "REWRITE"
    QUARANTINE = "QUARANTINE"
    KILL_SWITCH = "KILL_SWITCH"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    SUPPRESSED = "suppressed"


class FindingVerification(StrEnum):
    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"
    POTENTIAL = "potential"
    INCONCLUSIVE = "inconclusive"


class ReachabilityStatus(StrEnum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"


class PolicyStage(StrEnum):
    INGRESS = "ingress"
    PRE_LLM = "pre_llm"
    PRE_TOOL = "pre_tool"
    POST_TOOL = "post_tool"
    SYSTEM_CALL = "system_call"


class PolicyState(StrEnum):
    DRAFT = "draft"
    VALIDATED = "validated"
    DRY_RUN = "dry_run"
    APPROVED = "approved"
    SIGNED = "signed"
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    ROLLED_BACK = "rolled_back"


class SensitiveDataClass(StrEnum):
    SECRET = "SECRET"
    PII = "PII"
    TENANT_DATA = "TENANT_DATA"
    PROMPT_CONTENT = "PROMPT_CONTENT"
    COMMAND = "COMMAND"
    PATH = "PATH"


class TaintLabel(StrEnum):
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"
    UNTRUSTED_SKILL = "UNTRUSTED_SKILL"
    UNTRUSTED_TOOL_DESC = "UNTRUSTED_TOOL_DESC"
    SECRET = "SECRET"
    TENANT_DATA = "TENANT_DATA"
    USER_CONTROLLED = "USER_CONTROLLED"
    NETWORK_CONTROLLED = "NETWORK_CONTROLLED"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    CONTEXT = "CONTEXT"
    FILE_CONTENT = "FILE_CONTENT"
    LLM_OUTPUT = "LLM_OUTPUT"
    COMMAND = "COMMAND"
    PATH = "PATH"


class SourceTrust(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    MIXED = "mixed"
    UNKNOWN = "unknown"


class ModelDecisionInfluence(StrEnum):
    NONE = "NONE"
    ADVISORY = "ADVISORY"
    SUPPORTING = "SUPPORTING"
    AUDIT_UPGRADE = "AUDIT_UPGRADE"
    PENDING = "PENDING"
    BLOCK = "BLOCK"
