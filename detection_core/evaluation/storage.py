"""SQLite persistence for reproducible benchmark evaluation runs."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from threading import RLock

from agentshield.agentguard.detection_core.evaluation.models import EvaluationRun


class SQLiteEvaluationRepository:
    def __init__(self, path: Path) -> None:
        self._connection = sqlite3.connect(path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._lock = RLock()
        with self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS evaluation_runs (
                    evaluation_id TEXT PRIMARY KEY,
                    generated_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )

    def close(self) -> None:
        self._connection.close()

    def save(self, run: EvaluationRun) -> None:
        payload = run.model_dump_json()
        with self._lock, self._connection:
            self._connection.execute(
                """
                INSERT INTO evaluation_runs (evaluation_id, generated_at, payload)
                VALUES (?, ?, ?)
                ON CONFLICT(evaluation_id) DO UPDATE SET
                    generated_at=excluded.generated_at,
                    payload=excluded.payload
                """,
                (
                    run.report.evaluation_id,
                    run.report.generated_at.isoformat(),
                    payload,
                ),
            )

    def get(self, evaluation_id: str) -> EvaluationRun | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT payload FROM evaluation_runs WHERE evaluation_id = ?",
                (evaluation_id,),
            ).fetchone()
        return EvaluationRun.model_validate_json(row["payload"]) if row else None

    def list(self) -> tuple[EvaluationRun, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM evaluation_runs ORDER BY generated_at DESC"
            ).fetchall()
        return tuple(EvaluationRun.model_validate_json(row["payload"]) for row in rows)
