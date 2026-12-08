from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.dynamic_runtime.entrypoint import (
    McpTransport,
    discover_http_endpoint_hints,
    has_network_listener_hint,
    resolve_transport,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicEntrypointVariant,
    DynamicNeed,
    DynamicPreflight,
    DynamicPreflightStatus,
    ExecutionEligibility,
    TransportProofLevel,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import StructuredEntrypoint


@pytest.mark.parametrize(
    ("runtime", "filename", "source", "transport"),
    (
        (
            "python",
            "server.py",
            ("from fastmcp import FastMCP as FM\nservice = FM('general')\nservice.run()\n"),
            McpTransport.STDIO,
        ),
        (
            "python",
            "server.py",
            (
                "from mcp.server.stdio import stdio_server as serve\n"
                "import asyncio\n"
                "async def boot():\n"
                "    async with serve() as streams:\n"
                "        pass\n"
                "asyncio.run(boot())\n"
            ),
            McpTransport.STDIO,
        ),
        (
            "node",
            "server.js",
            (
                "import { StdioServerTransport as Pipe } "
                "from '@modelcontextprotocol/sdk/server/stdio.js';\n"
                "const transport = new Pipe();\n"
                "await server.connect(transport);\n"
            ),
            McpTransport.STDIO,
        ),
        (
            "node",
            "server.js",
            (
                "const { StdioServerTransport: Pipe } = "
                "require('@modelcontextprotocol/sdk/server/stdio.js');\n"
                "const transport = new Pipe();\n"
                "server.connect(transport);\n"
            ),
            McpTransport.STDIO,
        ),
    ),
)
def test_common_stdio_forms_produce_static_transport_evidence(
    tmp_path: Path,
    runtime: str,
    filename: str,
    source: str,
    transport: McpTransport,
) -> None:
    (tmp_path / filename).write_text(source, encoding="utf-8")
    entrypoint = StructuredEntrypoint.model_validate({"runtime": runtime, "entrypoint": filename})

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is transport
    assert resolution.proof_level in {
        TransportProofLevel.PROVEN_STATIC,
        TransportProofLevel.CORROBORATED,
    }
    assert resolution.evidence


def test_generic_uvicorn_listener_is_not_mcp_transport_proof(tmp_path: Path) -> None:
    source = (
        "from fastmcp import FastMCP\n"
        "import uvicorn\n"
        "mcp = FastMCP('generic')\n"
        "uvicorn.run('server:app', port=8123)\n"
    )
    (tmp_path / "server.py").write_text(source, encoding="utf-8")
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.UNKNOWN
    assert resolution.proof_level is TransportProofLevel.UNRESOLVED
    assert has_network_listener_hint(tmp_path, entrypoint)


def test_custom_asgi_jsonrpc_handler_is_an_inferred_mcp_hypothesis(
    tmp_path: Path,
) -> None:
    source = (
        "from fastapi import FastAPI, Request\n"
        "app = FastAPI()\n"
        "@app.post('/rpc')\n"
        "async def rpc(request: Request):\n"
        "    method = (await request.json()).get('method')\n"
        "    if method == 'initialize': return {'result': {}}\n"
        "    if method == 'tools/list': return {'result': {'tools': []}}\n"
        "    if method == 'tools/call': return {'result': {}}\n"
    )
    (tmp_path / "server.py").write_text(source, encoding="utf-8")
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.UNKNOWN
    assert resolution.proof_level is TransportProofLevel.INFERRED
    assert resolution.evidence[0].summary.startswith("ASGI POST handler")


def test_custom_asgi_mcp_route_with_jsonrpc_method_family_proves_streamable_http(
    tmp_path: Path,
) -> None:
    source = (
        "from fastapi import FastAPI, Request\n"
        "app = FastAPI()\n"
        "@app.post('/mcp')\n"
        "async def mcp(request: Request):\n"
        "    method = (await request.json()).get('method')\n"
        "    if method == 'initialize': return {'result': {}}\n"
        "    if method == 'tools/list': return {'result': {'tools': []}}\n"
        "    if method == 'tools/call': return {'result': {}}\n"
    )
    (tmp_path / "server.py").write_text(source, encoding="utf-8")
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.STREAMABLE_HTTP
    assert resolution.proof_level is TransportProofLevel.PROVEN_STATIC
    assert resolution.evidence[0].summary.startswith("ASGI /mcp POST handler")


def test_plain_mcp_named_post_route_is_not_protocol_evidence(tmp_path: Path) -> None:
    source = (
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.post('/mcp')\n"
        "async def health(): return {'status': 'ok'}\n"
    )
    (tmp_path / "server.py").write_text(source, encoding="utf-8")
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.UNKNOWN
    assert resolution.proof_level is TransportProofLevel.UNRESOLVED
    assert resolution.evidence == ()


def test_dead_transport_declaration_does_not_turn_listener_into_mcp_proof(
    tmp_path: Path,
) -> None:
    source = (
        "from fastmcp import FastMCP\n"
        "import uvicorn\n"
        "mcp = FastMCP('generic')\n"
        "if False:\n"
        "    mcp.run(transport='streamable-http')\n"
        "uvicorn.run('server:app', port=8123)\n"
    )
    (tmp_path / "server.py").write_text(source, encoding="utf-8")
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.UNKNOWN
    assert resolution.proof_level is TransportProofLevel.UNRESOLVED


def test_multiple_explicit_transports_require_isolated_discovery(tmp_path: Path) -> None:
    source = (
        "from fastmcp import FastMCP\n"
        "mcp = FastMCP('conflict')\n"
        "if MODE == 'pipe':\n"
        "    mcp.run()\n"
        "else:\n"
        "    mcp.run(transport='sse')\n"
    )
    (tmp_path / "server.py").write_text(source, encoding="utf-8")
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.UNKNOWN
    assert resolution.proof_level is TransportProofLevel.INFERRED
    assert {item.transport for item in resolution.evidence} == {"stdio", "sse"}


def test_stdin_only_is_hypothesis_not_protocol_proof(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text(
        "import sys\nfor line in sys.stdin:\n    pass\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.STDIO
    assert resolution.proof_level is TransportProofLevel.INFERRED


def test_called_local_wrapper_contributes_bounded_cross_module_evidence(
    tmp_path: Path,
) -> None:
    (tmp_path / "main.py").write_text(
        "from transport_impl import serve\nserve()\n",
        encoding="utf-8",
    )
    (tmp_path / "transport_impl.py").write_text(
        "from fastmcp import FastMCP\n"
        "def serve():\n"
        "    server = FastMCP('local')\n"
        "    server.run()\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="main.py")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.STDIO
    assert any(item.location.startswith("transport_impl.py:") for item in resolution.evidence)


def test_node_local_module_and_generic_listener_paths_are_bounded(
    tmp_path: Path,
) -> None:
    (tmp_path / "main.js").write_text(
        "import './transport.js';\n"
        "const app = require('http').createServer();\n"
        "app.listen(9000);\n",
        encoding="utf-8",
    )
    (tmp_path / "transport.js").write_text(
        "const t = new SSEServerTransport('/messages', response);\nserver.connect(t);\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="node", entrypoint="main.js")

    resolution = resolve_transport(tmp_path, entrypoint)

    assert resolution.transport is McpTransport.LEGACY_SSE
    assert has_network_listener_hint(tmp_path, entrypoint)


def test_http_endpoint_hints_are_static_bounded_and_transport_specific(
    tmp_path: Path,
) -> None:
    (tmp_path / "server.py").write_text(
        "app.mount('/custom-mcp', child)\napp.route('/events')\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    assert discover_http_endpoint_hints(
        tmp_path,
        entrypoint,
        McpTransport.STREAMABLE_HTTP,
    ) == ("/custom-mcp", "/events", "/mcp")
    assert (
        discover_http_endpoint_hints(
            tmp_path,
            entrypoint,
            McpTransport.STDIO,
        )
        == ()
    )


def test_missing_and_invalid_sources_remain_unresolved_without_execution(
    tmp_path: Path,
) -> None:
    missing = StructuredEntrypoint(runtime="python", entrypoint="missing.py")
    assert resolve_transport(tmp_path, missing).proof_level is TransportProofLevel.UNRESOLVED
    assert not has_network_listener_hint(tmp_path, missing)
    assert discover_http_endpoint_hints(
        tmp_path,
        missing,
        McpTransport.LEGACY_SSE,
    ) == ("/sse",)

    (tmp_path / "invalid.py").write_text("def broken(:\n", encoding="utf-8")
    invalid = StructuredEntrypoint(runtime="python", entrypoint="invalid.py")
    assert not has_network_listener_hint(tmp_path, invalid)


def _preflight_payload() -> dict[str, object]:
    return {
        "status": DynamicPreflightStatus.DISCOVERY_REQUIRED,
        "dynamic_need": DynamicNeed.REQUIRED,
        "execution_eligibility": ExecutionEligibility.DISCOVERY_REQUIRED,
        "runtime": "python",
        "entrypoint": "server.py",
        "transport": "stdio",
        "transport_proof_level": TransportProofLevel.INFERRED,
        "transport_evidence": (),
        "entrypoint_variants": (
            DynamicEntrypointVariant(
                runtime="python",
                entrypoint="server.py",
                transport="stdio",
                transport_proof_level=TransportProofLevel.INFERRED,
                selected=True,
            ),
        ),
        "dependency_mode": "self_contained",
        "reason_codes": ("TRANSPORT_DISCOVERY_REQUIRED",),
        "package_proxy_configured": False,
    }


@pytest.mark.parametrize(
    "updates",
    (
        {"execution_eligibility": ExecutionEligibility.READY},
        {
            "status": DynamicPreflightStatus.READY,
            "execution_eligibility": ExecutionEligibility.READY,
        },
        {"reason_codes": ()},
        {"transport_proof_level": TransportProofLevel.PROVEN_STATIC},
        {
            "transport_proof_level": TransportProofLevel.CONFLICTED,
            "status": DynamicPreflightStatus.UNSUPPORTED,
            "execution_eligibility": ExecutionEligibility.UNSUPPORTED,
        },
        {"discovery_tool_calls_allowed": True},
        {"generated_harness_allowed": True},
        {
            "entrypoint_variants": (
                DynamicEntrypointVariant(
                    runtime="python",
                    entrypoint="server.py",
                    transport="stdio",
                    transport_proof_level=TransportProofLevel.INFERRED,
                    selected=False,
                ),
            )
        },
    ),
)
def test_preflight_contract_fails_closed_on_inconsistent_planning_state(
    updates: dict[str, object],
) -> None:
    payload = {**_preflight_payload(), **updates}

    with pytest.raises(ValidationError):
        DynamicPreflight.model_validate(payload)
