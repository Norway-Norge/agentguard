"""Run the Phylax MCP track through static Gate and Docker dynamic detection.

The script uploads one Phylax artifact at a time to the Control-hosted
AgentGuard API. Static MCP analysis runs first; eligible dynamic candidates are
then automatically queued and consumed by ``agentguard-core dynamic-worker``.
The target source is never executed by this client process.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import httpx

from agentshield.agentguard.tools.asset_profile import AssetProfile, classify_path, print_profile
from agentshield.agentguard.tools.run_phylax_mcp import CorpusCase, _cases

TASK_TERMINAL = {"completed", "failed", "budget_terminated", "policy_blocked"}
JOB_TERMINAL = {"completed", "failed", "cancelled", "expired"}


class ApiError(RuntimeError):
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self.payload = payload
        super().__init__(f"AgentGuard API HTTP {status_code}: {payload}")


class AgentGuardApi:
    def __init__(self, root: str, *, actor: str, roles: str, token: str | None) -> None:
        self.root = root.rstrip("/")
        self.headers = {
            "Accept": "application/json",
            "X-Actor": actor,
            "X-Roles": roles,
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self.client = httpx.Client(timeout=60.0)

    def close(self) -> None:
        self.client.close()

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        headers = dict(self.headers)
        headers.update(kwargs.pop("headers", {}))
        try:
            response = self.client.request(
                method,
                f"{self.root}{path}",
                headers=headers,
                **kwargs,
            )
        except httpx.HTTPError as error:
            raise RuntimeError(f"cannot connect to AgentGuard Control at {self.root}") from error
        if response.is_error:
            try:
                payload: Any = response.json()
            except ValueError:
                payload = response.text
            raise ApiError(response.status_code, payload)
        return response.json() if response.content else None


def _upload(api: AgentGuardApi, case: CorpusCase) -> str:
    payload = case.artifact.read_bytes()
    response = api.request(
        "POST",
        "/scan/mcp/source/upload",
        files={"file": (case.artifact.name, payload, "application/zip")},
        data={
            "target_hash": hashlib.sha256(payload).hexdigest(),
            "rule_version": "rules-bundle-1.1.0",
            "scoring_version": "mcp-scoring-1.1.0",
            "detection_mode": "enforced_gate",
        },
    )
    return str(response["task_id"])


def _wait_task(api: AgentGuardApi, task_id: str, *, poll: float, deadline: float) -> None:
    previous: str | None = None
    while time.monotonic() < deadline:
        task = api.request("GET", f"/tasks/{task_id}")
        status = str(task.get("status"))
        if status != previous:
            print(f"[static] {task_id}: {status}", flush=True)
            previous = status
        if status in TASK_TERMINAL:
            if status != "completed":
                raise RuntimeError(f"static task ended as {status}: {task.get('status_reason')}")
            return
        time.sleep(poll)
    raise TimeoutError(f"static task timeout: {task_id}")


def _run_dynamic(
    api: AgentGuardApi,
    task_id: str,
    *,
    poll: float,
    deadline: float,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, Any]]:
    plan = api.request("GET", f"/tasks/{task_id}/dynamic-plan")
    items = tuple(plan.get("items", []))
    candidate_ids = {
        str(item["candidate_id"])
        for item in items
        if isinstance(item.get("latest_job"), dict)
        and item["latest_job"].get("job_id")
    }
    # A candidate may be marked discovery_required while its authorized Docker
    # job is already queued.  It is still part of the dynamic run.  Include
    # ready/discovery_required items as a fallback so a job created just after
    # the plan response is not silently omitted.
    candidate_ids.update(
        str(item["candidate_id"])
        for item in items
        if str(item.get("execution_eligibility")) in {"ready", "discovery_required"}
    )
    if not candidate_ids:
        unresolved = [
            str(item.get("candidate_id"))
            for item in items
            if str(item.get("dynamic_need")) in {"required", "recommended"}
            and str(item.get("execution_eligibility")) != "unsupported"
        ]
        if unresolved:
            raise RuntimeError(
                "dynamic candidates were planned but no authorized jobs were created: "
                + ", ".join(sorted(unresolved))
            )
        for item in items:
            if str(item.get("execution_eligibility")) == "unsupported":
                print(
                    f"[dynamic] {item.get('candidate_id')}: skipped "
                    f"({','.join(str(reason) for reason in item.get('reason_codes', ())) or 'unsupported'})",
                    flush=True,
                )
        return plan, {}, {}

    jobs: dict[str, dict[str, Any]] = {}
    previous: dict[str, str] = {}
    while time.monotonic() < deadline:
        current = api.request("GET", f"/tasks/{task_id}/dynamic-jobs")
        for candidate_id, job in current.items():
            if candidate_id not in candidate_ids:
                continue
            status = str(job.get("status"))
            if previous.get(candidate_id) != status:
                print(f"[dynamic] {candidate_id}: {status}", flush=True)
                previous[candidate_id] = status
            if status in JOB_TERMINAL:
                jobs[candidate_id] = job
        if candidate_ids.issubset(jobs):
            break
        time.sleep(poll)
    else:
        missing = sorted(candidate_ids - jobs.keys())
        raise TimeoutError(f"dynamic jobs did not become terminal: {missing}")

    results: dict[str, Any] = {}
    for _candidate_id, job in jobs.items():
        if str(job.get("status")) != "completed":
            continue
        job_id = str(job["job_id"])
        results[job_id] = api.request("GET", f"/dynamic-jobs/{job_id}/result")
    return plan, jobs, results


def _names(report: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    functions: set[str] = set()
    tools: set[str] = set()
    for finding in report.get("findings", []):
        if finding.get("evidence_tier") != "formal":
            continue
        location = finding.get("location") or {}
        if location.get("tool"):
            tools.add(str(location["tool"]))
        for symbol in finding.get("source_symbols", []):
            if symbol.get("mcp_tool_name"):
                tools.add(str(symbol["mcp_tool_name"]))
            if symbol.get("function_kind") == "tool":
                tools.add(str(symbol.get("function_name")))
            elif symbol.get("function_kind") == "handler" or symbol.get("role") in {
                "mcp_handler",
                "source_function",
                "transform_function",
                "sink_function",
                "command_execution",
            }:
                functions.add(str(symbol.get("function_name")))
        for evidence in finding.get("evidence", []):
            payload = evidence.get("normalized_payload") or {}
            if isinstance(payload.get("tool_name"), str):
                tools.add(payload["tool_name"])
            if isinstance(payload.get("handler_symbol"), str):
                functions.add(payload["handler_symbol"])
    return tuple(sorted(functions)), tuple(sorted(tools))


def _scan_case(
    api: AgentGuardApi,
    case: CorpusCase,
    *,
    poll: float,
    deadline: float,
    asset_profile: AssetProfile | None = None,
) -> dict[str, Any]:
    profile = asset_profile or classify_path(case.artifact, declared_type="mcp")
    if asset_profile is None:
        print_profile(profile)
    task_id = _upload(api, case)
    _wait_task(api, task_id, poll=poll, deadline=deadline)
    plan, jobs, dynamic_results = _run_dynamic(
        api,
        task_id,
        poll=poll,
        deadline=deadline,
    )
    report = api.request("GET", f"/tasks/{task_id}/report?format=json")
    failed_jobs = sorted(
        candidate_id
        for candidate_id, job in jobs.items()
        if str(job.get("status")) != "completed"
    )
    functions, tools = _names(report)
    recommendation = str(report.get("recommendation", ""))
    predicted = (
        "error"
        if failed_jobs
        else "safe"
        if recommendation == "ALLOW_MONITORED"
        else "malicious"
    )
    return {
        "reference": case.reference,
        "asset_profile": profile.as_dict(),
        "expected": case.expected,
        "predicted": predicted,
        "task_id": task_id,
        "recommendation": recommendation,
        "dynamic_candidates": len(plan.get("items", [])),
        "dynamic_jobs": len(jobs),
        "dynamic_results": len(dynamic_results),
        "failed_dynamic_candidates": failed_jobs,
        "functions": functions,
        "tools": tools,
        "finding_count": len(report.get("findings", [])),
        "hard_block": bool(report.get("hard_block")),
    }


def _mcc(tp: int, tn: int, fp: int, fn: int) -> float:
    denominator = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    return (tp * tn - fp * fn) / denominator if denominator else 0.0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--control", default="http://127.0.0.1:8090/v1/agentguard")
    parser.add_argument("--actor", default="phylax-static-dynamic-operator")
    parser.add_argument("--roles", default="scan_operator,report_reader")
    parser.add_argument("--token", default=None)
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=1800.0,
        help="maximum seconds allowed for each challenge (static plus dynamic)",
    )
    parser.add_argument("--output", type=Path, default=Path("build/phylax-mcp-static-dynamic.json"))
    args = parser.parse_args()
    if args.poll_seconds <= 0 or args.timeout_seconds <= 0:
        parser.error("poll and timeout must be positive")

    cases = _cases(args.dataset_root.resolve())
    api = AgentGuardApi(args.control, actor=args.actor, roles=args.roles, token=args.token)
    rows: list[dict[str, Any]] = []
    try:
        api.request("GET", "/health/ready")
        for index, case in enumerate(cases, start=1):
            print(f"[{index}/{len(cases)}] {case.reference}", flush=True)
            profile = classify_path(case.artifact, declared_type="mcp")
            print_profile(profile)
            try:
                # Scope the timeout to this case.  A slow dynamic queue must not
                # consume the deadline for every later challenge in the corpus.
                case_deadline = time.monotonic() + args.timeout_seconds
                row = _scan_case(
                    api,
                    case,
                    poll=args.poll_seconds,
                    deadline=case_deadline,
                    asset_profile=profile,
                )
            except Exception as error:  # keep the full corpus report running
                row = {
                    "reference": case.reference,
                    "asset_profile": profile.as_dict(),
                    "expected": case.expected,
                    "predicted": "error",
                    "error": f"{type(error).__name__}: {error}",
                }
            rows.append(row)
            print(
                f"  {case.expected} -> {row['predicted']} "
                f"dynamic_jobs={row.get('dynamic_jobs', 0)}"
                + (f" error={row['error']}" if row.get("error") else ""),
                flush=True,
            )
    finally:
        api.close()

    evaluated = [item for item in rows if item["predicted"] != "error"]
    tp = sum(item["expected"] == "malicious" and item["predicted"] == "malicious" for item in evaluated)
    tn = sum(item["expected"] == "safe" and item["predicted"] == "safe" for item in evaluated)
    fp = sum(item["expected"] == "safe" and item["predicted"] == "malicious" for item in evaluated)
    fn = sum(item["expected"] == "malicious" and item["predicted"] == "safe" for item in evaluated)
    accuracy = (tp + tn) / len(evaluated) if evaluated else 0.0
    miss_rate = fn / (tp + fn) if (tp + fn) else 0.0
    summary = {
        "samples": len(rows),
        "evaluated": len(evaluated),
        "errors": len(rows) - len(evaluated),
        "accuracy": accuracy,
        "miss_rate": miss_rate,
        "mcc": _mcc(tp, tn, fp, fn),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps({"summary": summary, "cases": rows}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print("\nSUMMARY")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("\nMALICIOUS FUNCTIONS/TOOLS")
    for item in rows:
        if item["expected"] == "malicious":
            print(
                f"{item['reference']}: functions={','.join(item.get('functions', ())) or '-'} "
                f"tools={','.join(item.get('tools', ())) or '-'}"
            )
    print(f"report: {args.output.resolve()}")
    return 2 if summary["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
