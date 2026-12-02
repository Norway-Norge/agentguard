"""Load one statically selected ASGI application inside the target sandbox."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any


def _fail(reason: str) -> int:
    print(json.dumps({"error": "ASGI_LAUNCHER_FAILED", "reason": reason}), file=sys.stderr)
    return 2


def main() -> int:
    if len(sys.argv) != 3:
        return _fail("ASGI_LAUNCHER_INPUT_INVALID")
    source = Path(sys.argv[1]).resolve()
    target_name = sys.argv[2]
    if not source.is_file() or source.suffix.casefold() != ".py":
        return _fail("ASGI_ENTRYPOINT_INVALID")
    if not target_name.isidentifier():
        return _fail("ASGI_TARGET_INVALID")
    sys.path.insert(0, str(source.parent))
    spec = importlib.util.spec_from_file_location("agentguard_asgi_target", source)
    if spec is None or spec.loader is None:
        return _fail("ASGI_MODULE_UNRESOLVED")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        return _fail(f"ASGI_IMPORT_FAILED:{type(exc).__name__}")
    application: Any = vars(module).get(target_name)
    if application is None or not callable(application):
        return _fail("ASGI_APPLICATION_UNRESOLVED")
    try:
        import uvicorn
    except (ImportError, ModuleNotFoundError):
        return _fail("ASGI_SERVER_DEPENDENCY_UNAVAILABLE")
    uvicorn.run(application, host="0.0.0.0", port=8000, access_log=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
