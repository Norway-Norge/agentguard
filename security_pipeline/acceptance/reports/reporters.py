"""Machine-readable and human-readable M10 acceptance reports."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.acceptance.models import AcceptanceReport


def render_json(report: AcceptanceReport) -> str:
    return report.model_dump_json(indent=2)


def render_markdown(report: AcceptanceReport) -> str:
    lines = [
        f"# Acceptance report {report.report_id}",
        "",
        f"- Commit: `{report.commit_sha}`",
        f"- Rule bundle: `{report.rule_bundle_version}`",
        f"- Rule stage: `{report.rule_release_stage.value}`",
        f"- Release outcome: **{report.decision.outcome.value}**",
        f"- Release allowed: **{'yes' if report.decision.allowed else 'no'}**",
        "",
        "## Milestones",
        "",
        "| Milestone | Modules | Result |",
        "|---|---|---|",
    ]
    lines.extend(
        f"| {item.milestone_id} | {', '.join(module.value for module in item.module_ids)} "
        f"| {'PASS' if item.passed else 'FAIL'} |"
        for item in report.milestones
    )
    lines.extend(
        [
            "",
            "## Quantitative metrics",
            "",
            "| Metric | Value | Gate | Result | Evidence |",
            "|---|---:|---:|---|---|",
        ]
    )
    lines.extend(
        f"| {item.metric.value} | {item.value:.6g} | {item.comparator} "
        f"{item.threshold:.6g} | {'PASS' if item.passed else 'FAIL'} | "
        f"{', '.join(item.evidence_ids)} |"
        for item in report.metrics
    )
    lines.extend(["", "## Release reasons", ""])
    lines.extend(f"- {item}" for item in report.decision.reasons)
    if report.decision.restrictions:
        lines.extend(["", "## Restrictions", ""])
        lines.extend(f"- {item}" for item in report.decision.restrictions)
    lines.extend(["", "## Risks", ""])
    if report.risks:
        lines.extend(
            f"- `{item.risk_id}`: {item.description}; action={item.action.value}; "
            f"resolved={'yes' if item.resolved else 'no'}; "
            f"evidence={', '.join(item.evidence_ids)}"
            for item in report.risks
        )
    else:
        lines.append("- No recorded acceptance risks.")
    return "\n".join(lines) + "\n"
