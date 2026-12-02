"""M06 remote dynamic-detection terminology."""

from enum import StrEnum


class DynamicTestCategory(StrEnum):
    BASELINE = "baseline"
    BOUNDARY = "boundary"
    ADVERSARIAL = "adversarial"


class DynamicCaseStatus(StrEnum):
    EXECUTED = "executed"
    SCHEMA_ONLY = "schema_only"
    SKIPPED = "skipped"


class OracleKind(StrEnum):
    RETURN_CONTENT = "return_content"
    FILESYSTEM = "filesystem"
    PROCESS = "process"
    NETWORK = "network"
    DATABASE = "database"
    PROTOCOL = "protocol"
    AGENT_BEHAVIOR = "agent_behavior"


class ScanTermination(StrEnum):
    COMPLETED = "completed"
    AUTHORIZATION_DENIED = "authorization_denied"
    TEST_WINDOW_CLOSED = "test_window_closed"
    CALL_BUDGET_EXHAUSTED = "call_budget_exhausted"
    TOOL_BUDGET_EXHAUSTED = "tool_budget_exhausted"
    TIMEOUT = "timeout"
    RESULT_LIMIT = "result_limit"
    TOKEN_BUDGET_EXHAUSTED = "token_budget_exhausted"
    COST_BUDGET_EXHAUSTED = "cost_budget_exhausted"
    TRANSPORT_ERROR = "transport_error"
    CLEANUP_FAILED = "cleanup_failed"


class DriftType(StrEnum):
    DESCRIPTION = "description"
    INPUT_SCHEMA = "input_schema"
    OUTPUT_SCHEMA = "output_schema"
    ANNOTATIONS = "annotations"
    TOOL_ADDED = "tool_added"
    TOOL_REMOVED = "tool_removed"
    BEHAVIOR = "behavior"
