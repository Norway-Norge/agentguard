"""Filesystem-backed rule registry, schema validation, locking, and signing."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any, cast

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.governance.calibration import CalibrationService
from agentshield.agentguard.security_pipeline.governance.models import (
    CalibrationRecord,
    CorpusCase,
    DynamicTemplate,
    RuleBundle,
    RuleBundleManifest,
    RuleDefinition,
    ScoringPolicy,
    TaintRiskMatrix,
    TestKind,
    VersionLock,
)


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode()


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _mapping(path: Path) -> dict[str, Any]:
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"cannot load rule document {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"rule document must be a mapping: {path}")
    return cast(dict[str, Any], loaded)


class RuleRegistry:
    """Load an immutable, globally unique, version-locked rule bundle."""

    def __init__(self, root: Path, *, signing_key: bytes, signer: str) -> None:
        self.root = root.resolve()
        if not signing_key:
            raise ValueError("rule bundle signing key cannot be empty")
        self.signing_key = signing_key
        self.signer = signer

    def _documents(self) -> Iterable[tuple[Path, dict[str, Any]]]:
        if not self.root.is_dir():
            raise ValueError(f"rule root does not exist: {self.root}")
        for path in sorted(self.root.rglob("*.yaml")):
            resolved = path.resolve()
            if not resolved.is_relative_to(self.root):
                raise ValueError(f"rule document escapes registry root: {path}")
            document = _mapping(path)
            if document.get("registry_scope") in {"plans_v2_plus", "staged_detection"}:
                continue
            yield path, document

    def load(
        self,
        *,
        bundle_id: str,
        bundle_version: str,
        corpus_version: str,
        calibration_version: str,
        created_at: datetime,
    ) -> RuleBundle:
        rules: list[RuleDefinition] = []
        scoring: list[ScoringPolicy] = []
        templates: list[DynamicTemplate] = []
        risk_matrices: list[TaintRiskMatrix] = []
        corpus: list[CorpusCase] = []
        calibrations: list[CalibrationRecord] = []
        for path, document in self._documents():
            document_type = document.get("document_type")
            raw_items = document.get("items")
            if not isinstance(raw_items, list):
                raise ValueError(f"{path} requires an items list")
            if document_type == "rules":
                rules.extend(RuleDefinition.model_validate(item) for item in raw_items)
            elif document_type == "scoring":
                scoring.extend(ScoringPolicy.model_validate(item) for item in raw_items)
            elif document_type == "dynamic_templates":
                templates.extend(DynamicTemplate.model_validate(item) for item in raw_items)
            elif document_type == "taint_risk_matrix":
                risk_matrices.extend(TaintRiskMatrix.model_validate(item) for item in raw_items)
            elif document_type == "corpus":
                corpus.extend(CorpusCase.model_validate(item) for item in raw_items)
            elif document_type == "calibration":
                calibrations.extend(CalibrationRecord.model_validate(item) for item in raw_items)
            else:
                raise ValueError(f"{path} has unsupported document_type {document_type!r}")

        self._validate_cross_references(
            rules,
            scoring,
            templates,
            risk_matrices,
            corpus,
            calibrations,
        )
        self._validate_corpus_files(corpus)
        self._validate_yara_sources(rules)
        rules.sort(key=lambda item: item.rule_id)
        scoring.sort(key=lambda item: item.config_id)
        templates.sort(key=lambda item: item.template_id)
        risk_matrices.sort(key=lambda item: item.matrix_id)
        corpus.sort(key=lambda item: item.test_id)
        calibrations.sort(key=lambda item: item.rule_id)
        version_lock = VersionLock(
            bundle_version=bundle_version,
            scoring_versions={item.config_id: item.version for item in scoring},
            corpus_version=corpus_version,
            calibration_version=calibration_version,
        )
        runtime_rule_hashes = self._runtime_rule_hashes()
        contents = {
            "rules": [item.model_dump(mode="json") for item in rules],
            "scoring": [item.model_dump(mode="json") for item in scoring],
            "dynamic_templates": [item.model_dump(mode="json") for item in templates],
            "taint_risk_matrices": [item.model_dump(mode="json") for item in risk_matrices],
            "corpus": [item.model_dump(mode="json") for item in corpus],
            "calibrations": [item.model_dump(mode="json") for item in calibrations],
            "version_lock": version_lock.model_dump(mode="json"),
            "runtime_rule_hashes": runtime_rule_hashes,
        }
        content_digest = _digest(contents)
        signature = hmac.new(
            self.signing_key,
            content_digest.encode(),
            hashlib.sha256,
        ).hexdigest()
        manifest = RuleBundleManifest(
            bundle_id=bundle_id,
            version_lock=version_lock,
            rule_versions={item.rule_id: item.version for item in rules},
            dynamic_template_versions={item.template_id: item.version for item in templates},
            taint_risk_matrix_versions={item.matrix_id: item.version for item in risk_matrices},
            runtime_rule_hashes=runtime_rule_hashes,
            content_digest=content_digest,
            signature=signature,
            signed_by=self.signer,
            created_at=created_at,
        )
        return RuleBundle(
            manifest=manifest,
            rules=tuple(rules),
            scoring=tuple(scoring),
            dynamic_templates=tuple(templates),
            taint_risk_matrices=tuple(risk_matrices),
            corpus=tuple(corpus),
            calibrations=tuple(calibrations),
        )

    def verify(self, bundle: RuleBundle) -> bool:
        contents = {
            "rules": [item.model_dump(mode="json") for item in bundle.rules],
            "scoring": [item.model_dump(mode="json") for item in bundle.scoring],
            "dynamic_templates": [
                item.model_dump(mode="json") for item in bundle.dynamic_templates
            ],
            "taint_risk_matrices": [
                item.model_dump(mode="json") for item in bundle.taint_risk_matrices
            ],
            "corpus": [item.model_dump(mode="json") for item in bundle.corpus],
            "calibrations": [item.model_dump(mode="json") for item in bundle.calibrations],
            "version_lock": bundle.manifest.version_lock.model_dump(mode="json"),
        }
        if bundle.manifest.runtime_rule_hashes:
            try:
                current_hashes = self._runtime_rule_hashes()
            except (OSError, ValueError):
                return False
            if current_hashes != bundle.manifest.runtime_rule_hashes:
                return False
            contents["runtime_rule_hashes"] = bundle.manifest.runtime_rule_hashes
        digest = _digest(contents)
        expected = hmac.new(self.signing_key, digest.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(digest, bundle.manifest.content_digest) and hmac.compare_digest(
            expected, bundle.manifest.signature
        )

    def _runtime_rule_hashes(self) -> dict[str, str]:
        directory = self.root / "skill" / "static"
        if not directory.is_dir():
            raise ValueError("Skill static rule directory is missing")
        hashes: dict[str, str] = {}
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.suffix.casefold() not in {".json", ".yaml", ".yar"}:
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(self.root) or not resolved.is_file():
                raise ValueError(f"runtime rule file escapes registry root: {path}")
            hashes[path.relative_to(self.root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        if not hashes:
            raise ValueError("Skill runtime rule files are missing")
        return hashes

    def _validate_corpus_files(self, corpus: list[CorpusCase]) -> None:
        for case in corpus:
            sample = (self.root / case.sample_ref).resolve()
            if not sample.is_relative_to(self.root) or not sample.is_file():
                raise ValueError(f"corpus sample is missing or escapes rule root: {case.test_id}")
            try:
                digest = hashlib.sha256(sample.read_bytes()).hexdigest()
            except OSError as exc:
                raise ValueError(f"cannot read corpus sample {case.test_id}: {exc}") from exc
            if not hmac.compare_digest(digest, case.sample_sha256):
                raise ValueError(f"corpus sample digest mismatch: {case.test_id}")

    def _validate_yara_sources(self, rules: list[RuleDefinition]) -> None:
        expected = {rule.rule_id for rule in rules if rule.engine is AnalyzerEngine.YARA}
        actual: set[str] = set()
        for path in sorted(self.root.rglob("*.yar")):
            resolved = path.resolve()
            if not resolved.is_relative_to(self.root):
                raise ValueError(f"YARA source escapes rule root: {path}")
            try:
                source = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as exc:
                raise ValueError(f"cannot read YARA source {path}: {exc}") from exc
            match = re.search(r'rule_id\s*=\s*"([^"]+)"', source)
            if (
                match is None
                or "rule " not in source
                or "strings:" not in source
                or "condition:" not in source
                or source.count("{") != source.count("}")
            ):
                raise ValueError(f"invalid governed YARA source: {path}")
            rule_id = match.group(1)
            if rule_id in actual:
                raise ValueError(f"duplicate YARA source for {rule_id}")
            actual.add(rule_id)
        if actual != expected:
            raise ValueError("YARA metadata and governed .yar sources must match exactly")

    @staticmethod
    def _validate_cross_references(
        rules: list[RuleDefinition],
        scoring: list[ScoringPolicy],
        templates: list[DynamicTemplate],
        risk_matrices: list[TaintRiskMatrix],
        corpus: list[CorpusCase],
        calibrations: list[CalibrationRecord],
    ) -> None:
        if not all((rules, scoring, templates, risk_matrices, corpus, calibrations)):
            raise ValueError(
                "bundle requires rules, scoring, dynamic templates, taint risk matrices, "
                "corpus, and calibration"
            )
        rule_ids = [item.rule_id for item in rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("rule_id must be globally unique")
        config_ids = [item.config_id for item in scoring]
        if len(config_ids) != len(set(config_ids)):
            raise ValueError("scoring config_id must be unique")
        template_ids = [item.template_id for item in templates]
        if len(template_ids) != len(set(template_ids)):
            raise ValueError("dynamic template_id must be unique")
        matrix_ids = [item.matrix_id for item in risk_matrices]
        if len(matrix_ids) != len(set(matrix_ids)) or {item.target for item in risk_matrices} != {
            "skill",
            "mcp",
        }:
            raise ValueError("taint risk matrices require unique Skill and MCP definitions")
        case_by_id = {item.test_id: item for item in corpus}
        if len(case_by_id) != len(corpus):
            raise ValueError("corpus test_id must be globally unique")
        known_rules = set(rule_ids)
        for case in corpus:
            if not set(case.rule_ids).issubset(known_rules):
                raise ValueError(f"corpus case {case.test_id} references an unknown rule")
        for rule in rules:
            for reference in rule.tests:
                referenced_case = case_by_id.get(reference.test_id)
                if (
                    referenced_case is None
                    or rule.rule_id not in referenced_case.rule_ids
                    or reference.kind is not referenced_case.kind
                ):
                    raise ValueError(f"rule {rule.rule_id} has an invalid test reference")
                treatment_tests = {
                    TestKind.TREATMENT_VALID,
                    TestKind.TREATMENT_MISSING_PRECONDITION,
                    TestKind.TREATMENT_WRONG_SINK,
                    TestKind.TREATMENT_BYPASS,
                }
                if reference.kind in treatment_tests and (referenced_case.taint_assertion is None):
                    raise ValueError(
                        f"treatment test {reference.test_id} requires a taint transition assertion"
                    )
                if (
                    reference.kind is TestKind.TREATMENT_VALID
                    and rule.treatment
                    and referenced_case.taint_assertion
                    and (
                        referenced_case.taint_assertion.expected_state
                        is not rule.treatment.output_state
                        or not set(rule.treatment.output_labels).issubset(
                            referenced_case.taint_assertion.output_labels
                        )
                    )
                ):
                    raise ValueError(
                        f"valid treatment test for {rule.rule_id} has the wrong transition"
                    )
        calibration_by_rule = {item.rule_id: item for item in calibrations}
        if len(calibration_by_rule) != len(calibrations) or set(calibration_by_rule) != known_rules:
            raise ValueError("every rule requires exactly one calibration record")
        for rule in rules:
            record = calibration_by_rule[rule.rule_id]
            if record.rule_version != rule.version:
                raise ValueError(f"calibration version mismatch for {rule.rule_id}")
            expected = CalibrationService.confidence(record)
            if abs(expected - rule.c_i) > 0.0001:
                raise ValueError(f"c_i for {rule.rule_id} does not match calibration provenance")
