"""Fail-closed checks for the extracted detection-core boundary."""

from __future__ import annotations

import ast
from pathlib import Path

from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT, validate_rule_bundle

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = PACKAGE_ROOT.parents[2]
EXCLUDED_PATHS = (
    "api.py",
    "composition.py",
)
PROHIBITED_IMPORT_PREFIXES = (
    "agentshield.agentguard.acceptance",
    "agentshield.agentguard.api",
    "agentshield.agentguard.composition",
    "agentshield.agentguard.governance",
    "agentshield.agentguard.scanners",
)


def _agentguard_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(
                alias.name
                for alias in node.names
                if alias.name.startswith("agentshield.agentguard")
            )
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith("agentshield.agentguard"):
                imports.add(node.module)
    return imports


def _module_exists(module: str) -> bool:
    relative = Path(*module.split("."))
    return (REPOSITORY_ROOT / "src" / relative).with_suffix(".py").is_file() or (
        REPOSITORY_ROOT / "src" / relative / "__init__.py"
    ).is_file()


def main() -> None:
    validate_rule_bundle(BUILTIN_RULE_ROOT)
    unexpected = tuple(item for item in EXCLUDED_PATHS if (PACKAGE_ROOT / item).exists())
    if unexpected:
        raise RuntimeError("excluded application paths are present: " + ", ".join(unexpected))
    imports = {
        imported
        for path in PACKAGE_ROOT.rglob("*.py")
        for imported in _agentguard_imports(path)
    }
    prohibited = tuple(
        sorted(
            imported
            for imported in imports
            if imported.startswith(PROHIBITED_IMPORT_PREFIXES)
        )
    )
    missing_modules = tuple(
        sorted(imported for imported in imports if not _module_exists(imported))
    )
    if prohibited:
        raise RuntimeError("application-layer imports are present: " + ", ".join(prohibited))
    if missing_modules:
        raise RuntimeError("local imports escape the core: " + ", ".join(missing_modules))


if __name__ == "__main__":
    main()
