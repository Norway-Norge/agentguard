"""Canonical plans-v2 terminology."""

from enum import StrEnum


class ModuleId(StrEnum):
    M00 = "M00"
    M01 = "M01"
    M02 = "M02"
    M03 = "M03"
    M04 = "M04"
    M05 = "M05"
    M06 = "M06"
    M07 = "M07"
    M08 = "M08"
    M09 = "M09"
    M10 = "M10"


class TargetType(StrEnum):
    SKILL = "skill"
    MCP_SOURCE = "mcp_source"
    MCP_REMOTE = "mcp_remote"


class ImplementationStatus(StrEnum):
    FOUNDATION_COMPLETE = "foundation_complete"
    IMPLEMENTATION_COMPLETE = "implementation_complete"
    PLANNED = "planned"


class TaintState(StrEnum):
    TAINTED = "TAINTED"
    VALIDATED = "VALIDATED"
    SANITIZED = "SANITIZED"
    DECLASSIFIED = "DECLASSIFIED"
    UNKNOWN = "UNKNOWN"


class TaintStepKind(StrEnum):
    PROPAGATION = "propagation"
    TRANSFORM = "transform"
    GUARD = "guard"
    VALIDATOR = "validator"
    SANITIZER = "sanitizer"
    DECLASSIFIER = "declassifier"


class ProofStatus(StrEnum):
    PROVEN = "proven"
    UNPROVEN = "unproven"
    BYPASSED = "bypassed"
    NOT_APPLICABLE = "not_applicable"


class PathKind(StrEnum):
    CODE_DATA_FLOW = "CODE_DATA_FLOW"
    INSTRUCTION_INTENT = "INSTRUCTION_INTENT"
    HYBRID_ATTACK_PATH = "HYBRID_ATTACK_PATH"


class ProofLevel(StrEnum):
    PROVEN = "PROVEN"
    CORROBORATED = "CORROBORATED"
    INFERRED = "INFERRED"
    POTENTIAL = "POTENTIAL"


class AnalysisStatus(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    TRUNCATED = "TRUNCATED"
    FAILED = "FAILED"


class CapabilityStatus(StrEnum):
    SUPPORTED = "SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"


class PathReachability(StrEnum):
    REACHABLE = "REACHABLE"
    UNREACHABLE = "UNREACHABLE"
    UNKNOWN = "UNKNOWN"


class ExecutionProof(StrEnum):
    STATIC_REACHABLE = "STATIC_REACHABLE"
    STATIC_UNREACHABLE = "STATIC_UNREACHABLE"
    STATIC_UNKNOWN = "STATIC_UNKNOWN"
    DYNAMIC_CONFIRMED = "DYNAMIC_CONFIRMED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class IntentDisposition(StrEnum):
    CONFIRMED_RISK = "CONFIRMED_RISK"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"
    NO_RELEVANT_RISK_DETECTED = "NO_RELEVANT_RISK_DETECTED"


class IntentLabel(StrEnum):
    BENIGN = "benign"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class UncertaintyImpact(StrEnum):
    NON_CRITICAL = "NON_CRITICAL"
    LOCAL = "LOCAL"
    DECISION_CRITICAL = "DECISION_CRITICAL"


class DetectionMode(StrEnum):
    CLASSIFICATION_ONLY = "classification_only"
    ADVISORY_GATE = "advisory_gate"
    ENFORCED_GATE = "enforced_gate"


class AnalysisOutcomeStatus(StrEnum):
    OK = "OK"
    PARTIAL = "PARTIAL"
    UNSCANNABLE = "UNSCANNABLE"
    INVALID_ARCHIVE = "INVALID_ARCHIVE"
    UNSUPPORTED_CONTENT = "UNSUPPORTED_CONTENT"
    ENGINE_ERROR = "ENGINE_ERROR"
    TIMEOUT = "TIMEOUT"
