from __future__ import annotations

import hashlib
import re
from pathlib import Path

from agentshield.agentguard.security_pipeline.common.dependencies import (
    DATA_CONTRACTS,
    MODULES,
    validate_architecture,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
PLAN_ROOT = PROJECT_ROOT / "docs" / "superpowers" / "plans-v2"
SOURCE_DOCUMENT = PLAN_ROOT / "恶意Skill与恶意MCP_Server多引擎检测规则设计方案_V1.1_取消独立ai.docx"
SOURCE_DOCUMENT_SHA256 = "fccd186d1b1615273c96c82b0859d48f9ac3081e73beeda6c810cb98bd93d19b"


def test_every_registered_plan_document_exists() -> None:
    for module in MODULES:
        assert (PROJECT_ROOT / module.plan_path).is_file(), module.module_id


def test_every_plan_has_steps_and_acceptance_criteria() -> None:
    plan_files = sorted(PLAN_ROOT.glob("*/*_实施方案_V1.1.md"))
    assert len(plan_files) == 11
    for plan_file in plan_files:
        text = plan_file.read_text(encoding="utf-8")
        steps = re.findall(r"^## Step \d+：", text, flags=re.MULTILINE)
        step_acceptance = re.findall(r"^### 本步骤验收标准$", text, flags=re.MULTILINE)
        assert steps, plan_file
        assert len(steps) == len(step_acceptance), plan_file
        assert "子模块功能验收标准" in text, plan_file
        assert "关联子模块" in text or "子模块目录" in text, plan_file


def test_m00_architecture_contract_is_valid() -> None:
    report = validate_architecture()
    assert report.is_valid, report.issues


def test_public_contract_catalog_matches_authoritative_registry() -> None:
    catalog = (PLAN_ROOT / "00_总览与模块依赖" / "公共数据合同清单_V1.1.md").read_text(
        encoding="utf-8"
    )
    documented = set(re.findall(r"^\| ([A-Z][A-Za-z]+) \| M\d{2} \|", catalog, re.MULTILINE))
    assert documented == {contract.name for contract in DATA_CONTRACTS}


def test_original_total_plan_is_unchanged() -> None:
    digest = hashlib.sha256(SOURCE_DOCUMENT.read_bytes()).hexdigest()
    assert digest == SOURCE_DOCUMENT_SHA256


def test_directory_skeleton_marks_unimplemented_modules_honestly() -> None:
    readme = (PROJECT_ROOT / "security_pipeline" / "README.md").read_text(encoding="utf-8")
    assert "Directory presence is not an implementation claim." in readme
    assert "| M00 | `common/` | foundation complete |" in readme
    for module_id in range(1, 11):
        assert f"| M{module_id:02d} " in readme
