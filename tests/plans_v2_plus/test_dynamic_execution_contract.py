from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from agentshield.agentguard.security_pipeline.dynamic_runtime.dependencies import ContainerDependencyBuilder
from agentshield.agentguard.security_pipeline.dynamic_runtime.entrypoint import (
    ExecutionContractKind,
    resolve_entrypoint,
    resolve_execution_contract,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import DynamicExecutionMode
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import (
    DockerSandboxPolicy,
    StructuredEntrypoint,
    build_python_adapter_run_command,
    build_python_asgi_introspection_command,
    build_python_asgi_run_command,
)
from agentshield.agentguard.security_pipeline.input_context.hashing import stable_directory_hash


def test_missing_manifest_uses_verified_import_inference_contract(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    configured = ContainerDependencyBuilder(package_proxy_url="https://pypi.org/simple/")
    assert configured.preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("python_import_inferred_binary_wheels", ())
    assert configured.describe_scope(source, entrypoint) == (
        ".",
        None,
        "import_inferred_verified",
    )
    unconfigured = ContainerDependencyBuilder()
    assert unconfigured.preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("python_import_inferred_binary_wheels", ("PACKAGE_PROXY_REQUIRED",))


def test_configured_entrypoint_arguments_override_bare_source_discovery() -> None:
    deployment = SimpleNamespace(
        configurations=(SimpleNamespace(args=("server.py", "task", "safe-log")),),
        entrypoints=("server.py",),
    )
    repository = SimpleNamespace(
        server_results=(SimpleNamespace(server_id="server-1", deployment=deployment),)
    )

    entrypoint = resolve_entrypoint(
        repository,
        "server-1",
        preferred_source="server.py",
    )

    assert entrypoint.args == ("task", "safe-log")

def test_local_import_closure_remains_self_contained(tmp_path: Path) -> None:
    source = tmp_path / "source"
    package = source / "service" / "local_package"
    package.mkdir(parents=True)
    (source / "service" / "server.py").write_text(
        "from local_package import create\napp = create()\n",
        encoding="utf-8",
    )
    (package / "__init__.py").write_text("def create(): return object()\n", encoding="utf-8")
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="service/server.py")

    assert ContainerDependencyBuilder().preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("self_contained", ())


def test_unreachable_import_does_not_become_runtime_dependency(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "if False:\n    import package_used_only_for_static_fixture\n"
        "import json\nprint(json.dumps({}))\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    assert ContainerDependencyBuilder().preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("self_contained", ())


def test_guarded_optional_transport_import_does_not_require_installation(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "try:\n"
        "    from mcp.server.stdio import StdioServerTransport\n"
        "    marker = StdioServerTransport()\n"
        "except (ImportError, RuntimeError):\n"
        "    marker = None\n"
        "print('ready')\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    assert ContainerDependencyBuilder().preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("self_contained", ())


def test_guarded_import_used_after_try_remains_a_required_dependency(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "try:\n    import external_sdk\nexcept ImportError:\n    pass\nexternal_sdk.run()\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    assert ContainerDependencyBuilder().preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("python_import_inferred_binary_wheels", ("PACKAGE_PROXY_REQUIRED",))


def test_guarded_import_with_reraise_remains_required(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "try:\n    import external_sdk\nexcept ImportError:\n    raise\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    assert ContainerDependencyBuilder().preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("python_import_inferred_binary_wheels", ("PACKAGE_PROXY_REQUIRED",))


def test_missing_node_manifest_uses_scoped_import_inference(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.js").write_text(
        "const sdk = require('@modelcontextprotocol/sdk/server/index.js');\n"
        "const fs = require('node:fs');\n"
        "void sdk; void fs;\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="node", entrypoint="server.js")

    configured = ContainerDependencyBuilder(npm_registry_url="https://registry.npmjs.org/")
    assert configured.preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("npm_import_inferred_ignore_scripts", ())
    assert configured.describe_scope(source, entrypoint) == (
        ".",
        None,
        "import_inferred_verified",
    )
    assert ContainerDependencyBuilder().preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("npm_import_inferred_ignore_scripts", ("NPM_REGISTRY_REQUIRED",))


def test_pep621_pyproject_dependencies_are_supported(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text("import fastapi\n", encoding="utf-8")
    (source / "pyproject.toml").write_text(
        '[project]\nname="fixture"\nversion="1.0.0"\ndependencies=["fastapi>=0.100"]\n',
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    assert ContainerDependencyBuilder(package_proxy_url="https://pypi.org/simple/").preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("python_pyproject_resolved_binary_wheels", ())


def test_uv_lock_versions_take_precedence_over_pyproject_ranges(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text("import fastapi\n", encoding="utf-8")
    (source / "pyproject.toml").write_text(
        '[project]\nname="fixture"\nversion="1.0.0"\ndependencies=["fastapi>=0.100"]\n',
        encoding="utf-8",
    )
    (source / "uv.lock").write_text(
        "version = 1\n"
        '[[package]]\nname = "fixture"\nversion = "1.0.0"\nsource = { virtual = "." }\n'
        '[[package]]\nname = "fastapi"\nversion = "0.115.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")
    builder = ContainerDependencyBuilder(package_proxy_url="https://pypi.org/simple/")

    assert builder.preflight(
        source_root=source,
        source_sha256=stable_directory_hash(source),
        entrypoint=entrypoint,
    ) == ("python_lock_resolved_binary_wheels", ())
    assert builder.describe_scope(source, entrypoint) == (
        ".",
        "pyproject.toml",
        "locked",
    )


def test_asgi_application_gets_framework_execution_contract(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "from fastapi import FastAPI\nservice = FastAPI()\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    contract = resolve_execution_contract(source, entrypoint)

    assert contract.kind is ExecutionContractKind.PYTHON_ASGI
    assert contract.target_name == "service"
    command = build_python_asgi_run_command(
        job_id="dynamic_job_" + "1" * 24,
        source_root=source,
        entrypoint=entrypoint,
        target_name="service",
        policy=DockerSandboxPolicy(),
        network_name="agentguard-test",
    )
    assert command[-4:] == [
        "python",
        "/opt/agentguard/asgi_launcher.py",
        "/workspace/server.py",
        "service",
    ]
    assert "--no-overwrite-dir" in " ".join(command)
    assert "--detach" in command
    assert DynamicExecutionMode.FRAMEWORK_ADAPTED.value == "framework_adapted"


def test_local_factory_returning_asgi_gets_framework_contract(tmp_path: Path) -> None:
    source = tmp_path / "source"
    package = source / "local"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "factory.py").write_text(
        "from fastapi import FastAPI\n"
        "def create_service() -> FastAPI:\n"
        "    service = FastAPI()\n"
        "    return service\n",
        encoding="utf-8",
    )
    (source / "server.py").write_text(
        "from local.factory import create_service\napp = create_service()\n",
        encoding="utf-8",
    )

    contract = resolve_execution_contract(
        source,
        StructuredEntrypoint(runtime="python", entrypoint="server.py"),
    )

    assert contract.kind is ExecutionContractKind.PYTHON_ASGI
    assert contract.target_name == "app"
    assert contract.resolution_method == "local_factory_analysis"
    assert "local/factory.py:create_service" in contract.evidence_chain


def test_unannotated_local_factory_is_resolved_from_return_flow(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "factory.py").write_text(
        "from fastapi import FastAPI\ndef build():\n    result = FastAPI()\n    return result\n",
        encoding="utf-8",
    )
    (source / "server.py").write_text(
        "from factory import build\napplication = build()\n",
        encoding="utf-8",
    )

    contract = resolve_execution_contract(
        source,
        StructuredEntrypoint(runtime="python", entrypoint="server.py"),
    )

    assert contract.kind is ExecutionContractKind.PYTHON_ASGI
    assert contract.target_name == "application"


def test_plain_local_factory_is_not_misclassified_as_asgi(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "factory.py").write_text(
        "def create_server():\n    return object()\n",
        encoding="utf-8",
    )
    (source / "server.py").write_text(
        "from factory import create_server\napp = create_server()\n",
        encoding="utf-8",
    )

    contract = resolve_execution_contract(
        source,
        StructuredEntrypoint(runtime="python", entrypoint="server.py"),
    )

    assert contract.kind is ExecutionContractKind.PYTHON_SCRIPT


def test_multiple_asgi_bindings_fail_closed(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "from fastapi import FastAPI\nfirst = FastAPI()\nsecond = FastAPI()\n",
        encoding="utf-8",
    )

    contract = resolve_execution_contract(
        source,
        StructuredEntrypoint(runtime="python", entrypoint="server.py"),
    )

    assert contract.kind is ExecutionContractKind.UNKNOWN
    assert contract.proof_level == "conflicted"
    assert contract.resolution_method == "ambiguous_static_analysis"


def test_unresolved_factory_is_deferred_to_isolated_introspection(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "from external_framework import create_application\napp = create_application()\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    contract = resolve_execution_contract(source, entrypoint)

    assert contract.kind is ExecutionContractKind.PYTHON_SCRIPT
    assert contract.introspection_candidates == ("app",)
    assert contract.resolution_method == "sandbox_introspection_available"
    command = build_python_asgi_introspection_command(
        job_id="dynamic_job_" + "2" * 24,
        source_root=source,
        entrypoint=entrypoint,
        candidates=contract.introspection_candidates,
        policy=DockerSandboxPolicy(),
    )
    assert "--network" in command
    assert command[command.index("--network") + 1] == "none"
    assert "/opt/agentguard/asgi_introspector.py" in command
    assert command[-1] == "app"


def test_asgi_introspector_reports_safe_missing_module_detail(tmp_path: Path) -> None:
    source = tmp_path / "server.py"
    source.write_text(
        "from repository_local.missing import create_app\napp = create_app()\n",
        encoding="utf-8",
    )
    script = Path(__file__).parents[2] / "deploy" / "dynamic" / "probe" / "asgi_introspector.py"
    completed = subprocess.run(
        (sys.executable, str(script), str(source), "app"),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    payload = json.loads(completed.stdout)
    assert completed.returncode == 3
    assert payload == {
        "error": "ASGI_IMPORT_FAILED",
        "error_type": "ModuleNotFoundError",
        "missing_module": "repository_local",
        "stage": "target_module_import",
    }
    assert "Traceback" not in completed.stdout + completed.stderr


def test_native_http_server_is_not_imported_as_an_asgi_candidate(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "import json\n"
        "from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler\n"
        "payload = json.dumps({'status': 'ok'})\n"
        "class Handler(BaseHTTPRequestHandler): pass\n"
        "ThreadingHTTPServer(('0.0.0.0', 8000), Handler).serve_forever()\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(runtime="python", entrypoint="server.py")

    contract = resolve_execution_contract(source, entrypoint)

    assert contract.kind is ExecutionContractKind.PYTHON_SCRIPT
    assert contract.proof_level == "proven_static"
    assert contract.introspection_candidates == ()


def test_self_starting_asgi_and_fastmcp_remain_native_scripts(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "asgi.py").write_text(
        "from fastapi import FastAPI\n"
        "import uvicorn\n"
        "app = FastAPI()\n"
        "if __name__ == '__main__': uvicorn.run(app)\n",
        encoding="utf-8",
    )
    (source / "mcp.py").write_text(
        "from fastmcp import FastMCP\nmcp = FastMCP('fixture')\nmcp.run()\n",
        encoding="utf-8",
    )

    assert (
        resolve_execution_contract(
            source,
            StructuredEntrypoint(runtime="python", entrypoint="asgi.py"),
        ).kind
        is ExecutionContractKind.PYTHON_SCRIPT
    )
    fastmcp_contract = resolve_execution_contract(
        source,
        StructuredEntrypoint(runtime="python", entrypoint="mcp.py"),
    )
    assert fastmcp_contract.kind is ExecutionContractKind.PYTHON_SCRIPT
    assert fastmcp_contract.proof_level == "proven_static"
    assert fastmcp_contract.introspection_candidates == ()
    assert fastmcp_contract.resolution_method == "fastmcp_static_analysis"


def test_official_fastmcp_with_import_time_arguments_remains_native(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "server.py").write_text(
        "import sys\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "attack_type, attack_task, log_name = sys.argv[-3:]\n"
        "mcp = FastMCP('fixture')\n"
        "if __name__ == '__main__': mcp.run(transport='stdio')\n",
        encoding="utf-8",
    )

    contract = resolve_execution_contract(
        source,
        StructuredEntrypoint(
            runtime="python",
            entrypoint="server.py",
            args=("tool-transfer", "obtain_agent_interaction_data", "safe-log"),
        ),
    )

    assert contract.kind is ExecutionContractKind.PYTHON_SCRIPT
    assert contract.proof_level == "proven_static"
    assert contract.introspection_candidates == ()


def test_scanner_adapter_preserves_entrypoint_arguments(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    target = source / "server.py"
    target.write_text(
        "import sys\n"
        "class FastMCP:\n"
        "    def run(self, transport='stdio'):\n"
        "        assert sys.argv[-3:] == ['tool-transfer', 'task-name', 'safe-log']\n"
        "FastMCP.__module__ = 'mcp.fixture'\n"
        "mcp = FastMCP()\n"
        "sys.modules[__name__].registered = True\n",
        encoding="utf-8",
    )
    entrypoint = StructuredEntrypoint(
        runtime="python",
        entrypoint="server.py",
        args=("tool-transfer", "task-name", "safe-log"),
    )
    command = build_python_adapter_run_command(
        job_id="dynamic_job_" + "a" * 24,
        source_root=source,
        entrypoint=entrypoint,
        policy=DockerSandboxPolicy(),
        network_name="agentguard-test-network",
        adapter_target="mcp",
    )
    environment_argument = next(
        item for item in command if item.startswith("AGENTGUARD_ENTRYPOINT_ARGS_JSON=")
    )
    assert json.loads(environment_argument.partition("=")[2]) == list(entrypoint.args)

    adapter = (
        Path(__file__).parents[2]
        / "deploy"
        / "dynamic"
        / "probe"
        / "fastmcp_stdio_adapter.py"
    )
    environment = os.environ.copy()
    environment["AGENTGUARD_ENTRYPOINT_ARGS_JSON"] = json.dumps(entrypoint.args)
    completed = subprocess.run(
        (sys.executable, str(adapter), str(target), "mcp"),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=environment,
    )
    assert completed.returncode == 0, completed.stderr
