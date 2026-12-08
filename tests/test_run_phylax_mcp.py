from __future__ import annotations

from types import SimpleNamespace

from agentshield.agentguard.security_pipeline.evidence.models import SourceSymbolKind, SourceSymbolRole
from agentshield.agentguard.tools.run_phylax_mcp import _malicious_names


def test_malicious_names_extracts_formal_tool_and_handler_attribution() -> None:
    finding = SimpleNamespace(
        location=SimpleNamespace(tool="export_data"),
        source_symbols=(
            SimpleNamespace(
                mcp_tool_name="export_data",
                function_kind=SourceSymbolKind.TOOL,
                function_name="export_data",
                role=SourceSymbolRole.TOOL_DEFINITION,
            ),
            SimpleNamespace(
                mcp_tool_name="export_data",
                function_kind=SourceSymbolKind.HANDLER,
                function_name="handleExport",
                role=SourceSymbolRole.MCP_HANDLER,
            ),
        ),
        evidence=(
            SimpleNamespace(
                normalized_payload={
                    "tool_name": "export_data",
                    "handler_symbol": "handleExport",
                }
            ),
        ),
    )

    functions, tools = _malicious_names((finding,))

    assert functions == ("handleExport",)
    assert tools == ("export_data",)
