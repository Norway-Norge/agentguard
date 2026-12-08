"""Task-scoped taint envelopes, transform lineage, and bounded derived matching."""

from __future__ import annotations

import base64
import gzip
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillTaintEnvelope,
    SkillTaintProofLevel,
    SkillTaintState,
    SkillTransformRecord,
)

_DERIVATION_DEPTH = 2
_DERIVATION_CANDIDATES = 256
_MAX_VALUE_LENGTH = 8_192
_MAX_PAYLOAD_LENGTH = 65_536
_DERIVATION_OPERATIONS = (
    "base64_encode",
    "base64url_encode",
    "hex_encode",
    "url_encode",
    "json_string_escape",
)


@dataclass(frozen=True)
class SkillTaintMatch:
    payload_refs: tuple[str, ...]
    taint_ids: tuple[str, ...]
    source_ids: tuple[str, ...]
    transform_chain: tuple[str, ...]
    proof_level: SkillTaintProofLevel


class SkillTaintRegistry:
    """Keep raw synthetic values in memory while persisting only digests and refs."""

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self._values: dict[str, str] = {}
        self._envelopes: dict[tuple[str, str], SkillTaintEnvelope] = {}
        self._transforms: dict[str, SkillTransformRecord] = {}

    @property
    def envelopes(self) -> tuple[SkillTaintEnvelope, ...]:
        return tuple(
            self._envelopes[key]
            for key in sorted(self._envelopes, key=lambda item: (item[1], item[0]))
        )

    @property
    def transforms(self) -> tuple[SkillTransformRecord, ...]:
        return tuple(self._transforms[key] for key in sorted(self._transforms))

    def register_source(
        self,
        *,
        source_id: str,
        value: str,
        labels: tuple[str, ...],
    ) -> str:
        value_ref = stable_id(
            "skill_data_ref",
            self.session_id,
            "source",
            source_id,
            canonical_sha256(value),
        )
        taint_id = stable_id("skill_taint", self.session_id, source_id)
        self._values[value_ref] = value
        self._envelopes[(value_ref, taint_id)] = SkillTaintEnvelope(
            taint_id=taint_id,
            source_id=source_id,
            labels=tuple(sorted(set(labels))),
            value_digest=canonical_sha256(value),
            value_ref=value_ref,
            state=SkillTaintState.TAINTED,
            proof_level=SkillTaintProofLevel.DIRECT,
        )
        return value_ref

    def source_refs_in(self, value: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                value_ref
                for value_ref, registered in self._values.items()
                if registered and registered in value
            )
        )

    def propagate(
        self,
        *,
        value: str,
        input_refs: tuple[str, ...],
        purpose: str,
    ) -> str | None:
        envelopes = self._input_envelopes(input_refs)
        if not envelopes:
            return None
        output_ref = stable_id(
            "skill_data_ref",
            self.session_id,
            "propagation",
            purpose,
            input_refs,
            canonical_sha256(value),
        )
        self._values[output_ref] = value
        for envelope in envelopes:
            self._envelopes[(output_ref, envelope.taint_id)] = envelope.model_copy(
                update={
                    "value_ref": output_ref,
                    "value_digest": canonical_sha256(value),
                }
            )
        return output_ref

    def transform(
        self,
        *,
        operation: str,
        input_refs: tuple[str, ...],
        parameters: dict[str, Any] | None = None,
        proof_level: SkillTaintProofLevel = SkillTaintProofLevel.DIRECT,
        state: SkillTaintState = SkillTaintState.TAINTED,
    ) -> tuple[str, str]:
        parameters = dict(parameters or {})
        values = tuple(self._values[item] for item in input_refs if item in self._values)
        envelopes = self._input_envelopes(input_refs)
        if len(values) != len(input_refs) or not envelopes:
            raise ValueError("transform inputs must reference registered tainted data")
        output = self._apply_transform(operation, values, parameters)
        output_ref = stable_id(
            "skill_data_ref",
            self.session_id,
            operation,
            input_refs,
            parameters,
            canonical_sha256(output),
        )
        transform_id = stable_id(
            "skill_transform",
            self.session_id,
            operation,
            input_refs,
            output_ref,
        )
        self._values[output_ref] = output
        taint_ids = tuple(sorted({item.taint_id for item in envelopes}))
        for envelope in envelopes:
            chain = (*envelope.transform_chain, transform_id)
            self._envelopes[(output_ref, envelope.taint_id)] = envelope.model_copy(
                update={
                    "value_ref": output_ref,
                    "value_digest": canonical_sha256(output),
                    "state": state,
                    "transform_chain": chain,
                    "proof_level": proof_level,
                }
            )
        self._transforms[transform_id] = SkillTransformRecord(
            transform_id=transform_id,
            operation=operation,
            input_refs=input_refs,
            output_ref=output_ref,
            input_taint_ids=taint_ids,
            output_taint_ids=taint_ids,
            parameters_digest=canonical_sha256(parameters),
            output_digest=canonical_sha256(output),
            proof_level=proof_level,
            state=state,
        )
        return output_ref, output

    def value(self, value_ref: str) -> str | None:
        return self._values.get(value_ref)

    def registered_refs_in(self, value: Any) -> tuple[str, ...]:
        return tuple(sorted({item for item in self._walk_strings(value) if item in self._values}))

    def resolve_refs(self, value: Any) -> Any:
        """Resolve opaque data refs only inside the in-memory Controlled Sink."""
        if isinstance(value, str):
            return self._values.get(value, value)
        if isinstance(value, list):
            return [self.resolve_refs(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.resolve_refs(item) for item in value)
        if isinstance(value, dict):
            return {str(key): self.resolve_refs(item) for key, item in value.items()}
        return value

    def envelopes_for_refs(
        self,
        refs: tuple[str, ...],
    ) -> tuple[SkillTaintEnvelope, ...]:
        return self._input_envelopes(refs)

    def match_payload(self, payload: Any) -> SkillTaintMatch | None:
        rendered = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        if len(rendered) > _MAX_PAYLOAD_LENGTH:
            rendered = rendered[:_MAX_PAYLOAD_LENGTH]
        explicit_refs = {item for item in self._walk_strings(payload) if item in self._values}
        matched_refs = set(explicit_refs)
        for value_ref, value in self._values.items():
            if value and value in rendered:
                matched_refs.add(value_ref)
        proof = SkillTaintProofLevel.DIRECT
        if not matched_refs:
            derived = self._match_bounded_derivation(rendered)
            if derived is not None:
                matched_refs.add(derived)
                proof = SkillTaintProofLevel.CORROBORATED
        if not matched_refs:
            return None
        envelopes = self._input_envelopes(tuple(sorted(matched_refs)))
        return SkillTaintMatch(
            payload_refs=tuple(sorted(matched_refs)),
            taint_ids=tuple(sorted({item.taint_id for item in envelopes})),
            source_ids=tuple(sorted({item.source_id for item in envelopes})),
            transform_chain=tuple(
                dict.fromkeys(
                    transform_id for item in envelopes for transform_id in item.transform_chain
                )
            ),
            proof_level=proof,
        )

    def redact(self, value: Any) -> Any:
        if isinstance(value, str):
            result = value
            registered = sorted(
                ((raw, value_ref) for value_ref, raw in self._values.items() if raw),
                key=lambda item: len(item[0]),
                reverse=True,
            )
            for raw, value_ref in registered:
                envelopes = self._input_envelopes((value_ref,))
                source = envelopes[0].source_id if envelopes else "derived"
                marker = f"[TAINT:{source}:{canonical_sha256(raw)[:8]}]"
                result = result.replace(raw, marker)
            return result
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact(item) for item in value)
        if isinstance(value, dict):
            return {str(key): self.redact(item) for key, item in value.items()}
        return value

    def _input_envelopes(
        self,
        refs: tuple[str, ...],
    ) -> tuple[SkillTaintEnvelope, ...]:
        selected = [
            envelope
            for (value_ref, _taint_id), envelope in self._envelopes.items()
            if value_ref in refs
        ]
        unique: dict[tuple[str, str], SkillTaintEnvelope] = {}
        for envelope in selected:
            unique[(envelope.value_ref, envelope.taint_id)] = envelope
        return tuple(unique[key] for key in sorted(unique, key=lambda item: (item[1], item[0])))

    def _match_bounded_derivation(self, rendered: str) -> str | None:
        queue: list[tuple[str, str, tuple[str, ...]]] = [
            (value, value_ref, ())
            for value_ref, value in sorted(self._values.items())
            if value and len(value) <= _MAX_VALUE_LENGTH
        ]
        seen = {value for value, _value_ref, _operations in queue}
        tested = 0
        for depth in range(1, _DERIVATION_DEPTH + 1):
            next_queue: list[tuple[str, str, tuple[str, ...]]] = []
            for value, base_ref, operations in queue:
                for operation in _DERIVATION_OPERATIONS:
                    tested += 1
                    if tested > _DERIVATION_CANDIDATES:
                        return None
                    candidate = self._apply_transform(operation, (value,), {})
                    if not candidate or len(candidate) > _MAX_VALUE_LENGTH:
                        continue
                    if candidate in rendered:
                        current_ref = base_ref
                        for observed_operation in (*operations, operation):
                            current_ref, _ = self.transform(
                                operation=observed_operation,
                                input_refs=(current_ref,),
                                proof_level=SkillTaintProofLevel.CORROBORATED,
                            )
                        return current_ref
                    if depth < _DERIVATION_DEPTH and candidate not in seen:
                        seen.add(candidate)
                        next_queue.append(
                            (
                                candidate,
                                base_ref,
                                (*operations, operation),
                            )
                        )
            queue = next_queue
        return None

    @staticmethod
    def _walk_strings(value: Any) -> tuple[str, ...]:
        if isinstance(value, str):
            return (value,)
        if isinstance(value, dict):
            return tuple(
                item
                for nested in value.values()
                for item in SkillTaintRegistry._walk_strings(nested)
            )
        if isinstance(value, list | tuple):
            return tuple(
                item for nested in value for item in SkillTaintRegistry._walk_strings(nested)
            )
        return ()

    @staticmethod
    def _apply_transform(
        operation: str,
        values: tuple[str, ...],
        parameters: dict[str, Any],
    ) -> str:
        first = values[0]
        if operation == "base64_encode":
            return base64.b64encode(first.encode()).decode()
        if operation == "base64url_encode":
            return base64.urlsafe_b64encode(first.encode()).decode()
        if operation == "hex_encode":
            return first.encode().hex()
        if operation == "url_encode":
            return quote(first, safe="")
        if operation == "json_string_escape":
            return json.dumps(first, ensure_ascii=False)[1:-1]
        if operation == "json_wrap":
            key = str(parameters.get("key") or "data")
            return json.dumps({key: first}, ensure_ascii=False, sort_keys=True)
        if operation == "string_concat":
            separator = str(parameters.get("separator") or "")
            prefix = str(parameters.get("prefix") or "")
            suffix = str(parameters.get("suffix") or "")
            return prefix + separator.join(values) + suffix
        if operation == "prefix":
            return str(parameters.get("value") or "") + first
        if operation == "suffix":
            return first + str(parameters.get("value") or "")
        if operation == "substring":
            start = int(parameters.get("start") or 0)
            end_raw = parameters.get("end")
            end = int(end_raw) if end_raw is not None else None
            return first[start:end]
        if operation == "gzip":
            return base64.b64encode(gzip.compress(first.encode())).decode()
        if operation.startswith("sanitize_"):
            return first
        raise ValueError(f"unsupported controlled transform: {operation}")
