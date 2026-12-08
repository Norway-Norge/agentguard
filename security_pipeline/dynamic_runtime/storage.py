"""SQLite persistence and atomic worker claims for dynamic MCP jobs."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import RLock

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicDiscoverySession,
    DynamicJob,
    DynamicJobEvent,
    DynamicJobStatus,
    DynamicResult,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.state_machine import DynamicJobStateMachine
from agentshield.agentguard.security_pipeline.platform.models import utc_now
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import SkillDynamicResult


class SQLiteDynamicJobStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._lock = RLock()
        with self._connection:
            self._connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS dynamic_authorizations (
                    authorization_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dynamic_jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS dynamic_jobs_status_idx
                    ON dynamic_jobs(status, updated_at);
                CREATE TABLE IF NOT EXISTS dynamic_job_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    job_id TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dynamic_results (
                    job_id TEXT PRIMARY KEY,
                    result_id TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS skill_dynamic_results (
                    job_id TEXT PRIMARY KEY,
                    result_id TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dynamic_discovery_sessions (
                    session_id TEXT PRIMARY KEY,
                    static_task_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    entrypoint TEXT NOT NULL,
                    execution_contract TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS dynamic_discovery_identity_idx
                    ON dynamic_discovery_sessions(
                        static_task_id,
                        server_id,
                        source_sha256,
                        artifact_sha256,
                        entrypoint,
                        execution_contract
                    );
                """
            )

    def close(self) -> None:
        self._connection.close()

    @staticmethod
    def _serialize(model: object) -> str:
        payload = model.model_dump(mode="json")  # type: ignore[attr-defined]
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    def save_job(self, job: DynamicJob) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                INSERT INTO dynamic_jobs(job_id, status, updated_at, payload)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    payload=excluded.payload
                """,
                (
                    job.job_id,
                    job.status.value,
                    job.updated_at.isoformat(),
                    self._serialize(job),
                ),
            )
            self._connection.execute(
                """
                INSERT INTO dynamic_authorizations(authorization_id, payload)
                VALUES (?, ?)
                ON CONFLICT(authorization_id) DO NOTHING
                """,
                (
                    job.authorization.authorization_id,
                    self._serialize(job.authorization),
                ),
            )

    def save_transition(
        self,
        previous: DynamicJob | None,
        current: DynamicJob,
        *,
        actor: str,
        reason_code: str,
    ) -> DynamicJobEvent:
        if previous is not None and previous.job_id != current.job_id:
            raise ValueError("dynamic transition cannot change the job identity")
        with self._lock, self._connection:
            self._upsert_job(current)
            event = self._append_transition_event(
                previous,
                current,
                actor=actor,
                reason_code=reason_code,
            )
        return event

    def _upsert_job(self, job: DynamicJob) -> None:
        self._connection.execute(
            """
            INSERT INTO dynamic_jobs(job_id, status, updated_at, payload)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                status=excluded.status,
                updated_at=excluded.updated_at,
                payload=excluded.payload
            """,
            (
                job.job_id,
                job.status.value,
                job.updated_at.isoformat(),
                self._serialize(job),
            ),
        )
        self._connection.execute(
            """
            INSERT INTO dynamic_authorizations(authorization_id, payload)
            VALUES (?, ?)
            ON CONFLICT(authorization_id) DO NOTHING
            """,
            (
                job.authorization.authorization_id,
                self._serialize(job.authorization),
            ),
        )

    def _append_transition_event(
        self,
        previous: DynamicJob | None,
        current: DynamicJob,
        *,
        actor: str,
        reason_code: str,
    ) -> DynamicJobEvent:
        last = self._connection.execute(
            """
            SELECT payload FROM dynamic_job_events
            WHERE job_id = ?
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (current.job_id,),
        ).fetchone()
        previous_hash = (
            DynamicJobEvent.model_validate_json(last["payload"]).event_hash if last else None
        )
        event_payload = {
            "job_id": current.job_id,
            "from_status": previous.status.value if previous else None,
            "to_status": current.status.value,
            "actor": actor,
            "reason_code": reason_code,
            "occurred_at": current.updated_at.isoformat(),
            "previous_hash": previous_hash,
        }
        event = DynamicJobEvent(
            event_id=stable_id(
                "dynamic_event",
                current.job_id,
                current.status.value,
                current.updated_at.isoformat(),
                previous_hash,
            ),
            job_id=current.job_id,
            from_status=previous.status if previous else None,
            to_status=current.status,
            actor=actor,
            reason_code=reason_code,
            occurred_at=current.updated_at,
            previous_hash=previous_hash,
            event_hash=canonical_sha256(event_payload),
        )
        self._connection.execute(
            """
            INSERT OR IGNORE INTO dynamic_job_events(event_id, job_id, payload)
            VALUES (?, ?, ?)
            """,
            (event.event_id, event.job_id, self._serialize(event)),
        )
        return event

    def append_progress(
        self,
        *,
        job_id: str,
        actor: str,
        event_type: str,
        summary: str,
        details: dict[str, JsonValue] | None = None,
        reason_code: str | None = None,
    ) -> DynamicJobEvent:
        """Append a redacted, user-visible execution update without changing job state."""

        with self._lock, self._connection:
            row = self._connection.execute(
                "SELECT payload FROM dynamic_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is None:
                raise LookupError("dynamic job was not found")
            job = DynamicJob.model_validate_json(row["payload"])
            last = self._connection.execute(
                """
                SELECT payload FROM dynamic_job_events
                WHERE job_id = ?
                ORDER BY sequence DESC
                LIMIT 1
                """,
                (job_id,),
            ).fetchone()
            previous_hash = (
                DynamicJobEvent.model_validate_json(last["payload"]).event_hash if last else None
            )
            occurred_at = utc_now()
            safe_details = details or {}
            event_payload = {
                "job_id": job_id,
                "from_status": job.status.value,
                "to_status": job.status.value,
                "actor": actor,
                "reason_code": reason_code,
                "occurred_at": occurred_at.isoformat(),
                "previous_hash": previous_hash,
                "event_type": event_type,
                "summary": summary,
                "details": safe_details,
            }
            event = DynamicJobEvent(
                event_id=stable_id(
                    "dynamic_event",
                    job_id,
                    event_type,
                    occurred_at.isoformat(),
                    previous_hash,
                ),
                job_id=job_id,
                from_status=job.status,
                to_status=job.status,
                actor=actor,
                reason_code=reason_code,
                event_type=event_type,
                summary=summary,
                details=safe_details,
                occurred_at=occurred_at,
                previous_hash=previous_hash,
                event_hash=canonical_sha256(event_payload),
            )
            self._connection.execute(
                """
                INSERT INTO dynamic_job_events(event_id, job_id, payload)
                VALUES (?, ?, ?)
                """,
                (event.event_id, event.job_id, self._serialize(event)),
            )
            return event

    def get_job(self, job_id: str) -> DynamicJob | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT payload FROM dynamic_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        return DynamicJob.model_validate_json(row["payload"]) if row else None

    def find_active(
        self,
        *,
        candidate_id: str,
        source_sha256: str,
        profile_values: tuple[str, ...],
    ) -> DynamicJob | None:
        terminal = {
            DynamicJobStatus.COMPLETED.value,
            DynamicJobStatus.FAILED.value,
            DynamicJobStatus.CANCELLED.value,
            DynamicJobStatus.EXPIRED.value,
        }
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM dynamic_jobs ORDER BY updated_at DESC"
            ).fetchall()
        for row in rows:
            job = DynamicJob.model_validate_json(row["payload"])
            if (
                job.status.value not in terminal
                and job.candidate.candidate_id == candidate_id
                and job.authorization.source_sha256 == source_sha256
                and tuple(sorted(item.value for item in job.authorization.profiles))
                == tuple(sorted(profile_values))
            ):
                return job
        return None

    def find_latest(
        self,
        *,
        static_task_id: str,
        candidate_id: str,
    ) -> DynamicJob | None:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM dynamic_jobs ORDER BY updated_at DESC"
            ).fetchall()
        for row in rows:
            job = DynamicJob.model_validate_json(row["payload"])
            if (
                job.authorization.static_task_id == static_task_id
                and job.authorization.candidate_id == candidate_id
            ):
                return job
        return None

    def find_latest_completed_for_source(
        self,
        *,
        candidate_id: str,
        source_sha256: str,
    ) -> DynamicJob | None:
        """Return reusable completed evidence for the exact candidate and source bytes."""
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT payload FROM dynamic_jobs
                WHERE status = ?
                ORDER BY updated_at DESC, job_id DESC
                """,
                (DynamicJobStatus.COMPLETED.value,),
            ).fetchall()
        for row in rows:
            job = DynamicJob.model_validate_json(row["payload"])
            if (
                job.authorization.candidate_id == candidate_id
                and job.authorization.source_sha256 == source_sha256
            ):
                return job
        return None

    def find_latest_for_task(self, static_task_id: str) -> tuple[DynamicJob, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM dynamic_jobs ORDER BY updated_at DESC, job_id DESC"
            ).fetchall()
        latest: dict[str, DynamicJob] = {}
        for row in rows:
            job = DynamicJob.model_validate_json(row["payload"])
            if job.authorization.static_task_id != static_task_id:
                continue
            latest.setdefault(job.authorization.candidate_id, job)
        return tuple(latest[candidate_id] for candidate_id in sorted(latest))

    def list_jobs(
        self,
        statuses: tuple[DynamicJobStatus, ...] | None = None,
    ) -> tuple[DynamicJob, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM dynamic_jobs ORDER BY updated_at, job_id"
            ).fetchall()
        jobs = tuple(DynamicJob.model_validate_json(row["payload"]) for row in rows)
        if statuses is None:
            return jobs
        selected = set(statuses)
        return tuple(job for job in jobs if job.status in selected)

    def claim_next(
        self,
        worker_id: str,
        *,
        target_type: TargetType = TargetType.MCP_SOURCE,
    ) -> DynamicJob | None:
        with self._lock, self._connection:
            rows = self._connection.execute(
                """
                SELECT payload FROM dynamic_jobs
                WHERE status = ?
                ORDER BY updated_at, job_id
                """,
                (DynamicJobStatus.QUEUED.value,),
            ).fetchall()
            for row in rows:
                job = DynamicJob.model_validate_json(row["payload"])
                if job.authorization.target_type != target_type:
                    continue
                if job.authorization.expires_at <= utc_now():
                    expired = job.model_copy(
                        update={
                            "status": DynamicJobStatus.EXPIRED,
                            "updated_at": utc_now(),
                        }
                    )
                    cursor = self._connection.execute(
                        """
                        UPDATE dynamic_jobs
                        SET status = ?, updated_at = ?, payload = ?
                        WHERE job_id = ? AND status = ?
                        """,
                        (
                            expired.status.value,
                            expired.updated_at.isoformat(),
                            self._serialize(expired),
                            expired.job_id,
                            DynamicJobStatus.QUEUED.value,
                        ),
                    )
                    if cursor.rowcount == 1:
                        self._append_transition_event(
                            job,
                            expired,
                            actor=worker_id,
                            reason_code="AUTHORIZATION_EXPIRED_BEFORE_CLAIM",
                        )
                    continue
                prepared = DynamicJobStateMachine.prepare(
                    job,
                    worker_id=worker_id,
                    actual_source_sha256=job.authorization.source_sha256,
                )
                cursor = self._connection.execute(
                    """
                    UPDATE dynamic_jobs
                    SET status = ?, updated_at = ?, payload = ?
                    WHERE job_id = ? AND status = ?
                    """,
                    (
                        prepared.status.value,
                        prepared.updated_at.isoformat(),
                        self._serialize(prepared),
                        prepared.job_id,
                        DynamicJobStatus.QUEUED.value,
                    ),
                )
                if cursor.rowcount == 1:
                    self._append_transition_event(
                        job,
                        prepared,
                        actor=worker_id,
                        reason_code="WORKER_ATOMIC_CLAIM",
                    )
                    return prepared
            return None

    def append_event(self, event: DynamicJobEvent) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                INSERT INTO dynamic_job_events(event_id, job_id, payload)
                VALUES (?, ?, ?)
                """,
                (event.event_id, event.job_id, self._serialize(event)),
            )

    def list_events(self, job_id: str) -> tuple[DynamicJobEvent, ...]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT payload FROM dynamic_job_events
                WHERE job_id = ?
                ORDER BY sequence
                """,
                (job_id,),
            ).fetchall()
        events = tuple(DynamicJobEvent.model_validate_json(row["payload"]) for row in rows)
        previous_hash: str | None = None
        for event in events:
            payload = {
                "job_id": event.job_id,
                "from_status": event.from_status.value if event.from_status else None,
                "to_status": event.to_status.value,
                "actor": event.actor,
                "reason_code": event.reason_code,
                "occurred_at": event.occurred_at.isoformat(),
                "previous_hash": previous_hash,
            }
            if event.event_type != "status" or event.summary is not None or event.details:
                payload.update(
                    {
                        "event_type": event.event_type,
                        "summary": event.summary,
                        "details": event.details,
                    }
                )
            if event.previous_hash != previous_hash or event.event_hash != canonical_sha256(
                payload
            ):
                raise ValueError("dynamic job audit hash chain is not contiguous")
            previous_hash = event.event_hash
        return events

    def save_result(self, result: DynamicResult) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                INSERT INTO dynamic_results(job_id, result_id, payload)
                VALUES (?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    result_id=excluded.result_id,
                    payload=excluded.payload
                """,
                (result.job_id, result.result_id, self._serialize(result)),
            )

    def get_result(self, job_id: str) -> DynamicResult | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT payload FROM dynamic_results WHERE job_id = ?", (job_id,)
            ).fetchone()
        return DynamicResult.model_validate_json(row["payload"]) if row else None

    def save_skill_result(self, result: SkillDynamicResult) -> None:
        serialized = self._serialize(result)
        with self._lock, self._connection:
            existing = self._connection.execute(
                "SELECT payload FROM skill_dynamic_results WHERE job_id = ?",
                (result.job_id,),
            ).fetchone()
            if existing is not None:
                if existing["payload"] != serialized:
                    raise ValueError("historical Skill dynamic results are immutable")
                return
            self._connection.execute(
                """
                INSERT INTO skill_dynamic_results(job_id, result_id, payload)
                VALUES (?, ?, ?)
                """,
                (result.job_id, result.result_id, serialized),
            )

    def get_skill_result(self, job_id: str) -> SkillDynamicResult | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT payload FROM skill_dynamic_results WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        return SkillDynamicResult.model_validate_json(row["payload"]) if row else None

    def save_discovery(self, session: DynamicDiscoverySession) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                INSERT INTO dynamic_discovery_sessions(
                    session_id,
                    static_task_id,
                    server_id,
                    source_sha256,
                    artifact_sha256,
                    entrypoint,
                    execution_contract,
                    payload
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(
                    static_task_id,
                    server_id,
                    source_sha256,
                    artifact_sha256,
                    entrypoint,
                    execution_contract
                ) DO NOTHING
                """,
                (
                    session.session_id,
                    session.static_task_id,
                    session.server_id,
                    session.source_sha256,
                    session.artifact_sha256,
                    session.entrypoint,
                    session.execution_contract,
                    self._serialize(session),
                ),
            )

    def find_discovery(
        self,
        *,
        static_task_id: str,
        server_id: str,
        source_sha256: str,
        artifact_sha256: str,
        entrypoint: str,
        execution_contract: str,
    ) -> DynamicDiscoverySession | None:
        with self._lock:
            row = self._connection.execute(
                """
                SELECT payload
                FROM dynamic_discovery_sessions
                WHERE static_task_id = ?
                  AND server_id = ?
                  AND source_sha256 = ?
                  AND artifact_sha256 = ?
                  AND entrypoint = ?
                  AND execution_contract = ?
                LIMIT 1
                """,
                (
                    static_task_id,
                    server_id,
                    source_sha256,
                    artifact_sha256,
                    entrypoint,
                    execution_contract,
                ),
            ).fetchone()
        return DynamicDiscoverySession.model_validate_json(row["payload"]) if row else None
