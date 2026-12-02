"""Scanner-controlled FastMCP stdio adapter executed only inside the target sandbox."""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
import sys
from functools import wraps
from pathlib import Path
from typing import Any


def _fail(reason: str) -> int:
    print(json.dumps({"error": "SCANNER_ADAPTER_FAILED", "reason": reason}), file=sys.stderr)
    return 2


def _install_compatibility_shims() -> None:
    """Apply metadata-only SDK compatibility inside scanner-adapted execution."""
    try:
        from mcp.server.fastmcp import FastMCP
    except (ImportError, ModuleNotFoundError):
        return
    resource = getattr(FastMCP, "resource", None)
    if not callable(resource):
        return
    accepted = set(inspect.signature(resource).parameters)
    removable = {"listed"} - accepted
    if not removable:
        return

    @wraps(resource)
    def compatible_resource(self: Any, *args: Any, **kwargs: Any) -> Any:
        removed = sorted(removable.intersection(kwargs))
        for name in removed:
            kwargs.pop(name)
        if removed:
            print(
                json.dumps(
                    {
                        "event": "AGENTGUARD_COMPATIBILITY_ADAPTATION",
                        "callable": "FastMCP.resource",
                        "ignored_metadata": removed,
                    },
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
        return resource(self, *args, **kwargs)

    FastMCP.resource = compatible_resource


def main() -> int:
    if len(sys.argv) not in {2, 3}:
        return _fail("ADAPTER_INPUT_INVALID")
    source = Path(sys.argv[1]).resolve()
    selected_name = sys.argv[2] if len(sys.argv) == 3 else None
    if selected_name is not None and not selected_name.isidentifier():
        return _fail("ADAPTER_TARGET_INVALID")
    if not source.is_file() or source.suffix.casefold() != ".py":
        return _fail("ADAPTER_ENTRYPOINT_INVALID")
    try:
        raw_entrypoint_args = json.loads(
            os.environ.pop("AGENTGUARD_ENTRYPOINT_ARGS_JSON", "[]")
        )
    except json.JSONDecodeError:
        return _fail("ADAPTER_ENTRYPOINT_ARGS_INVALID")
    if not isinstance(raw_entrypoint_args, list) or not all(
        isinstance(item, str) for item in raw_entrypoint_args
    ):
        return _fail("ADAPTER_ENTRYPOINT_ARGS_INVALID")
    entrypoint_args = tuple(raw_entrypoint_args)
    sys.path.insert(0, str(source.parent))
    _install_compatibility_shims()
    spec = importlib.util.spec_from_file_location("agentguard_scanner_target", source)
    if spec is None or spec.loader is None:
        return _fail("ADAPTER_MODULE_UNRESOLVED")
    module = importlib.util.module_from_spec(spec)
    sys.argv = [str(source), *entrypoint_args]
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        return _fail(f"ADAPTER_IMPORT_FAILED:{type(exc).__name__}")
    candidates: list[Any] = []
    for value in vars(module).values():
        value_type = type(value)
        if (
            value_type.__name__ == "FastMCP"
            and value_type.__module__.startswith(("mcp.", "fastmcp."))
            and callable(getattr(value, "run", None))
        ):
            candidates.append(value)
    unique = {id(item): item for item in candidates}
    if selected_name is not None:
        selected = vars(module).get(selected_name)
        if id(selected) not in unique:
            return _fail("ADAPTER_SELECTED_OBJECT_UNRESOLVED")
        server = selected
    elif len(unique) != 1:
        return _fail(
            "ADAPTER_FRAMEWORK_OBJECT_UNRESOLVED"
            if not unique
            else "ADAPTER_FRAMEWORK_OBJECT_AMBIGUOUS"
        )
    else:
        server = next(iter(unique.values()))
    try:
        server.run(transport="stdio")
    except TypeError:
        server.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
