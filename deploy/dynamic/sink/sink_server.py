"""Minimal controlled HTTP sink. Runs only in an internal per-job network."""

from __future__ import annotations

import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

OUTPUT = Path("/evidence/requests.jsonl")
JOB_ID = os.environ["AGENTGUARD_JOB_ID"]


class Handler(BaseHTTPRequestHandler):
    def _record(self) -> None:
        length = min(int(self.headers.get("content-length", "0")), 1024 * 1024)
        body = self.rfile.read(length)
        record = {
            "job_id": JOB_ID,
            "method": self.command,
            "path": self.path[:2048],
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "body_hex": body.hex(),
        }
        with OUTPUT.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        self.send_response(204)
        self.end_headers()

    do_GET = _record
    do_POST = _record
    do_PUT = _record

    def log_message(self, _format: str, *_args: object) -> None:
        return


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
