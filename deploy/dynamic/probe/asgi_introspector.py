"""Identify one ASGI callable after importing an authorized target in isolation."""

from __future__ import annotations

import importlib.util
import inspect
import json
import sys
from pathlib import Path
from typing import Any


def _is_asgi_callable(value: Any) -> bool:
    if not callable(value):
        return False
    try:
        signature = inspect.signature(value)
    except (TypeError, ValueError):
        try:
            signature = inspect.signature(value.__call__)
        except (AttributeError, TypeError, ValueError):
            return False
    positional = tuple(
        item
        for item in signature.parameters.values()
        if item.kind
        in {
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        }
    )
    names = tuple(item.name.casefold() for item in positional[-3:])
    return len(positional) >= 3 and names == ("scope", "receive", "send")


def main() -> int:
    if len(sys.argv) < 3:
        return 2
    source = Path(sys.argv[1]).resolve()
    candidates = tuple(item for item in sys.argv[2:] if item.isidentifier())
    if not source.is_file() or not candidates:
        return 2
    sys.path.insert(0, str(source.parent))
    spec = importlib.util.spec_from_file_location("agentguard_asgi_introspection", source)
    if spec is None or spec.loader is None:
        return 2
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        missing_module = exc.name if isinstance(exc, ModuleNotFoundError) else None
        print(
            json.dumps(
                {
                    "error": "ASGI_IMPORT_FAILED",
                    "error_type": type(exc).__name__,
                    "error_detail": str(exc)[:1000],
                    "missing_module": missing_module,
                    "stage": "target_module_import",
                },
                separators=(",", ":"),
            )
        )
        return 3
    matched = tuple(
        name for name in candidates if _is_asgi_callable(vars(module).get(name))
    )
    print(json.dumps({"targets": matched}, separators=(",", ":")))
    return 0 if len(matched) <= 1 else 4


if __name__ == "__main__":
    raise SystemExit(main())
