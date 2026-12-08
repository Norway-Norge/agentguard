from __future__ import annotations

import json
import hashlib
import hmac
import shutil
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT
from agentshield.agentguard.security_pipeline.skill.detection.rule_data import (
    auxiliary_pattern,
    load_ast_apis,
    load_ast_call_rules,
    load_regex_data,
    load_taint_data,
    load_yara_data,
    load_supply_evidence_rules,
)


def test_runtime_rule_data_loads_expected_families() -> None:
    regex = load_regex_data()
    yara = load_yara_data()
    taint = load_taint_data()
    assert len(regex) == 38
    assert len(yara) == 6
    assert "os.getenv" in taint.sources
    assert "subprocess.run" in taint.sinks
    assert taint.treatments[0].rule_id == "S-TAINT-GUARD-CMD-001"


def test_runtime_rule_data_rejects_duplicate_ids_and_invalid_labels(tmp_path: Path) -> None:
    root = BUILTIN_RULE_ROOT / "skill" / "static"
    regex = json.loads((root / "regex" / "runtime.json").read_text(encoding="utf-8"))
    regex.append(regex[0])
    path = tmp_path / "regex.json"
    path.write_text(json.dumps(regex), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_regex_data(path)

    taint = json.loads((root / "taint" / "runtime.json").read_text(encoding="utf-8"))
    taint["sources"]["input"][1] = ["NOT_A_LABEL"]
    path = tmp_path / "taint.json"
    path.write_text(json.dumps(taint), encoding="utf-8")
    with pytest.raises(ValueError):
        load_taint_data(path)


def test_runtime_yara_rules_reject_missing_groups(tmp_path: Path) -> None:
    path = tmp_path / "yara.json"
    data = json.loads((BUILTIN_RULE_ROOT / "skill/static/yara/runtime.json").read_text(encoding="utf-8"))
    data[0]["groups"] = data[0]["groups"][:1]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        load_yara_data(path)


def test_ast_api_families_are_loaded_and_validated(tmp_path: Path) -> None:
    source = BUILTIN_RULE_ROOT / "skill/static/ast/apis.json"
    data = json.loads(source.read_text(encoding="utf-8"))
    data["code_execution"].append("example.custom_eval")
    path = tmp_path / "apis.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert "example.custom_eval" in load_ast_apis(path)["code_execution"]
    del data["command_execution"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="AST API families"):
        load_ast_apis(path)


def test_auxiliary_patterns_preserve_flags_and_bytes() -> None:
    secret = auxiliary_pattern("ast_engine", "_SENSITIVE_ENVIRONMENT_NAME")
    assert secret.search("API_KEY")
    binary = auxiliary_pattern("supply_chain_engine", "_IDENTIFIER")
    assert binary.search(b"sample_identifier")


def test_ast_call_rule_conditions_and_references_are_validated(tmp_path: Path) -> None:
    data = json.loads((BUILTIN_RULE_ROOT / "skill/static/ast/call_rules.json").read_text(encoding="utf-8"))
    assert {rule.id for rule in load_ast_call_rules()} == {
        "S-AST-IMPORT-001", "S-AST-DESER-001", "S-AST-TLS-001"
    }
    path = tmp_path / "call_rules.json"
    data["rules"][0]["api_family"] = "missing_family"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown API family"):
        load_ast_call_rules(path)


def test_ast_rule_controls_detection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agentshield.agentguard.security_pipeline.skill.detection import ast_engine
    from agentshield.agentguard.security_pipeline.skill.detection.planner import SkillScanPlanner
    from agentshield.agentguard.tests.plans_v2.m03_helpers import prepare_skill

    _, context = prepare_skill(tmp_path, {"src/request.py": 'import requests\nrequests.get("https://example.test", verify=False)\n'})
    root = Path(context.resolved_input.isolated_root or "")
    plan = SkillScanPlanner().build(context)
    findings = ast_engine.SkillAstAnalyzer().analyze(root, plan)
    assert any(item.rule_id == "S-AST-TLS-001" for item in findings)
    rules = tuple(rule for rule in load_ast_call_rules() if rule.id != "S-AST-TLS-001")
    monkeypatch.setattr(ast_engine, "_AST_CALL_RULES", rules)
    assert not any(item.rule_id == "S-AST-TLS-001" for item in ast_engine.SkillAstAnalyzer().analyze(root, plan))


def test_ast_finding_profile_controls_severity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agentshield.agentguard.contracts.v1 import Severity
    from agentshield.agentguard.security_pipeline.skill.detection import ast_engine
    from agentshield.agentguard.security_pipeline.skill.detection.planner import SkillScanPlanner
    from agentshield.agentguard.tests.plans_v2.m03_helpers import prepare_skill

    _, context = prepare_skill(tmp_path, {"src/read.py": 'import os\nos.getenv("API_KEY")\n'})
    root = Path(context.resolved_input.isolated_root or "")
    plan = SkillScanPlanner().build(context)
    profiles = dict(ast_engine._RULE_PROFILES)
    profiles["S-AST-CRED-001"] = profiles["S-AST-CRED-001"].model_copy(update={"severity": Severity.HIGH})
    monkeypatch.setattr(ast_engine, "_RULE_PROFILES", profiles)
    finding = next(item for item in ast_engine.SkillAstAnalyzer().analyze(root, plan) if item.rule_id == "S-AST-CRED-001")
    assert finding.severity is Severity.HIGH


def test_incomplete_finding_profile_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agentshield.agentguard.security_pipeline.skill.detection import rule_data

    source = BUILTIN_RULE_ROOT / "skill/static/ast/finding_profiles.json"
    profiles = json.loads(source.read_text(encoding="utf-8"))
    del profiles["profiles"]["S-AST-CRED-001"]["severity"]
    target = tmp_path / "skill/static/ast/finding_profiles.json"
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps(profiles), encoding="utf-8")
    monkeypatch.setattr(rule_data, "BUILTIN_RULE_ROOT", tmp_path)
    with pytest.raises(ValueError, match="missing required fields"):
        rule_data.load_finding_profiles("ast_engine")


@pytest.mark.parametrize(
    ("source", "rule_id", "expected"),
    [
        ('import requests\nrequests.get("https://example.test", verify=False)\n', "S-AST-TLS-001", True),
        ('import requests\nrequests.get("https://example.test", verify=True)\n', "S-AST-TLS-001", False),
        ('import pickle\npickle.loads(payload)\n', "S-AST-DESER-001", True),
        ('import json\njson.loads(payload)\n', "S-AST-DESER-001", False),
        ('import importlib\nimportlib.import_module(module_name)\n', "S-AST-IMPORT-001", True),
        ('import importlib\nimportlib.import_module("json")\n', "S-AST-IMPORT-001", False),
    ],
)
def test_ast_declarative_rules_positive_and_negative(
    tmp_path: Path, source: str, rule_id: str, expected: bool
) -> None:
    from agentshield.agentguard.security_pipeline.skill.detection.ast_engine import SkillAstAnalyzer
    from agentshield.agentguard.security_pipeline.skill.detection.planner import SkillScanPlanner
    from agentshield.agentguard.tests.plans_v2.m03_helpers import prepare_skill

    _, context = prepare_skill(tmp_path, {"src/example.py": source})
    root = Path(context.resolved_input.isolated_root or "")
    findings = SkillAstAnalyzer().analyze(root, SkillScanPlanner().build(context))
    assert any(item.rule_id == rule_id for item in findings) is expected


def test_supply_rule_rejects_unknown_evidence(tmp_path: Path) -> None:
    source = BUILTIN_RULE_ROOT / "skill/static/dependency/evidence_rules.json"
    data = json.loads(source.read_text(encoding="utf-8"))
    data["rules"][0]["required_evidence"] = ["unknown"]
    path = tmp_path / "supply.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown evidence"):
        load_supply_evidence_rules(path)


def test_supply_rule_detects_disguised_archive(tmp_path: Path) -> None:
    from agentshield.agentguard.security_pipeline.input_context import InputContextService
    from agentshield.agentguard.security_pipeline.skill.detection.planner import SkillScanPlanner
    from agentshield.agentguard.security_pipeline.skill.detection.supply_chain_engine import SkillSupplyChainAnalyzer

    source = tmp_path / "source"
    source.mkdir()
    (source / "SKILL.md").write_text("---\nname: example\ndescription: example\n---\nExample.\n", encoding="utf-8")
    with zipfile.ZipFile(source / "payload.txt", "w") as archive:
        archive.writestr(".hidden/install.sh", "echo hello\n")
    context = InputContextService().prepare_local(source, tmp_path / "tasks", rule_config_version="skill-rules-1.1.0")
    root = Path(context.resolved_input.isolated_root or "")
    findings = SkillSupplyChainAnalyzer().analyze(root, SkillScanPlanner().build(context))
    assert any(item.rule_id == "S-SUPPLY-CONTAINER-EVASION-001" for item in findings)


def test_rule_bundle_signature_verifies_runtime_files(tmp_path: Path) -> None:
    from agentshield.agentguard.security_pipeline.governance.registry import RuleRegistry, _digest

    root = tmp_path / "rules"
    shutil.copytree(BUILTIN_RULE_ROOT / "skill" / "static", root / "skill" / "static")
    registry = RuleRegistry(root, signing_key=b"test-key", signer="test")
    hashes = registry._runtime_rule_hashes()
    version = SimpleNamespace(model_dump=lambda **kwargs: {"bundle_version": "1.0.0"})
    contents = {key: [] for key in ("rules", "scoring", "dynamic_templates", "taint_risk_matrices", "corpus", "calibrations")}
    contents.update(version_lock=version.model_dump(), runtime_rule_hashes=hashes)
    digest = _digest(contents)
    manifest = SimpleNamespace(version_lock=version, runtime_rule_hashes=hashes, content_digest=digest,
                               signature=hmac.new(b"test-key", digest.encode(), hashlib.sha256).hexdigest())
    bundle = SimpleNamespace(manifest=manifest, rules=(), scoring=(), dynamic_templates=(),
                             taint_risk_matrices=(), corpus=(), calibrations=())
    assert registry.verify(bundle)
    path = root / "skill/static/ast/call_rules.json"
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert not registry.verify(bundle)
