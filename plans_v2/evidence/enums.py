"""M02 evidence, graph, and fusion terminology."""

from enum import StrEnum


class AnalyzerEngine(StrEnum):
    REGEX = "regex"
    AST = "ast"
    TAINT = "taint"
    YARA = "yara"
    DEPENDENCY = "dependency"
    PROTOCOL = "protocol"
    DYNAMIC = "dynamic"
    LLM = "llm"
    SEMANTIC = "semantic"


class AnalysisCompleteness(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class EvidenceOrigin(StrEnum):
    STATIC = "static"
    DYNAMIC = "dynamic"


class EvidenceTier(StrEnum):
    """Whether evidence is decision-grade, pending proof, or contextual only."""

    ATTENTION = "attention"
    FORMAL = "formal"
    CANDIDATE = "candidate"
    INFORMATIONAL = "informational"


class NormalizationKind(StrEnum):
    ENCODING = "encoding"
    SERIALIZATION = "serialization"
    FORMATTING = "formatting"
    ESCAPING = "escaping"


class GraphNodeKind(StrEnum):
    INSTRUCTION = "instruction"
    ACTION = "action"
    SOURCE = "source"
    PROPAGATION = "propagation"
    TRANSFORM = "transform"
    GUARD = "guard"
    VALIDATOR = "validator"
    SANITIZER = "sanitizer"
    DECLASSIFIER = "declassifier"
    SINK = "sink"
    ASSET = "asset"
    EXTERNAL_TARGET = "external_target"
    IMPACT = "impact"
    UNCERTAINTY = "uncertainty"
    LLM_REVIEW = "llm_review"


class GraphEdgeKind(StrEnum):
    INSTRUCTS = "instructs"
    READS = "reads"
    SENDS = "sends"
    IMPLEMENTS = "implements"
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    REVIEWED_BY = "reviewed_by"
    ASSIGNMENT = "assignment"
    CONTAINER = "container"
    FORMAT = "format"
    FUNCTION_SUMMARY = "function_summary"
    CALL = "call"
    TOOL_CHAIN = "tool_chain"
    STATE_TRANSITION = "state_transition"
    AFFECTS = "affects"
    TARGETS = "targets"


class OracleStatus(StrEnum):
    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"
    INCONCLUSIVE = "inconclusive"


class DriftKind(StrEnum):
    DESCRIPTION = "description"
    SCHEMA = "schema"
    SIDE_EFFECT = "side_effect"
