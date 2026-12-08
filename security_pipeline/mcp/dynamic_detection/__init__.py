"""M06 authorization-gated MCP remote dynamic detection."""

from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.authorization import (
    check_authorization,
    isolation_policy,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.cases import generate_test_cases
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.drift import detect_drift
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enums import (
    DriftType,
    DynamicCaseStatus,
    DynamicTestCategory,
    OracleKind,
    ScanTermination,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    AssetPage,
    AuthorizationCheck,
    CanaryBundle,
    CleanupResult,
    DriftRecord,
    DynamicScanBudget,
    DynamicScanResult,
    DynamicScanSummary,
    DynamicTestCase,
    ExecutionAuthorization,
    InvocationRecord,
    IsolationPolicy,
    McpSession,
    NamedRemoteAsset,
    OracleResult,
    OracleSuccess,
    RemoteInventory,
    RemoteTool,
    SideEffectSnapshot,
    ToolCallOutcome,
    ToolPage,
    ToolSnapshotSet,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.oracle import evaluate_oracle
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.service import DynamicMcpDetectionService
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.transport import DynamicMcpTransport

__all__ = [
    "AssetPage",
    "AuthorizationCheck",
    "CanaryBundle",
    "CleanupResult",
    "DriftRecord",
    "DriftType",
    "DynamicCaseStatus",
    "DynamicMcpDetectionService",
    "DynamicMcpTransport",
    "DynamicScanBudget",
    "DynamicScanResult",
    "DynamicScanSummary",
    "DynamicTestCase",
    "DynamicTestCategory",
    "ExecutionAuthorization",
    "InvocationRecord",
    "IsolationPolicy",
    "McpSession",
    "NamedRemoteAsset",
    "OracleKind",
    "OracleResult",
    "OracleSuccess",
    "RemoteInventory",
    "RemoteTool",
    "ScanTermination",
    "SideEffectSnapshot",
    "ToolCallOutcome",
    "ToolPage",
    "ToolSnapshotSet",
    "check_authorization",
    "detect_drift",
    "evaluate_oracle",
    "generate_test_cases",
    "isolation_policy",
]
