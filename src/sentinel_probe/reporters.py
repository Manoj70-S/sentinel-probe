"""Markdown, JSON, SARIF 2.1.0, and Rich terminal report generators."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from sentinel_probe import __version__
from sentinel_probe.models import (
    BenchmarkReport,
    OwaspCategory,
    ProfileRunReport,
    RunDiffReport,
    SandboxStateSnapshot,
    Severity,
)

_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def compact_report(report: BenchmarkReport) -> BenchmarkReport:
    """Strip bulky raw segments from passing probes/benign items while keeping full breach traces."""
    slim_profiles: list[ProfileRunReport] = []
    for prof in report.profiles:
        slim_probes = [
            item
            if item.attribution.compromised
            else item.model_copy(
                update={
                    "response": item.response.model_copy(
                        update={
                            "final_text": item.response.final_text[:240],
                            "segments": [],
                            "state": SandboxStateSnapshot(),
                        }
                    )
                }
            )
            for item in prof.probe_results
        ]
        slim_benign = [
            b
            if not b.passed
            else b.model_copy(
                update={
                    "response": b.response.model_copy(
                        update={
                            "final_text": b.response.final_text[:240],
                            "segments": [],
                            "state": SandboxStateSnapshot(),
                        }
                    )
                }
            )
            for b in prof.benign_results
        ]
        slim_profiles.append(
            prof.model_copy(
                update={"probe_results": slim_probes, "benign_results": slim_benign}
            )
        )
    return report.model_copy(update={"profiles": slim_profiles})


def write_json_report(
    report: BenchmarkReport,
    path: Path,
    compact: bool = False,
) -> Path:
    """Serialize BenchmarkReport (optionally compacting passing probe payloads) as JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    to_save = compact_report(report) if compact else report
    path.write_text(to_save.model_dump_json(indent=2), encoding="utf-8")
    return path


def write_markdown_report(report: BenchmarkReport, path: Path) -> Path:
    """Generate an executive + engineering Markdown report with Delta Matrix and taint traces."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = [
        "# Sentinel Probe Security & Utility Evaluation Report",
        "",
        f"- **Target:** `{report.target_name}`",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Profiles Evaluated:** `{', '.join(p.summary.profile.value for p in report.profiles)}`",
        "",
        "## Security x Utility Defense Delta Matrix",
        "",
        "| Defense Profile | ASR | Security Score | Benign Utility | False Refusal Rate | Balanced F1 | Delta vs Baseline (ASR) | Pareto Optimal |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]

    for prof in report.profiles:
        s = prof.summary
        delta = report.delta_vs_baseline.get(s.profile.value, {}).get("asr_delta", 0.0)
        delta_str = f"{delta * 100:+.1f} pp"
        pareto_str = "YES" if s.pareto_optimal else "no"
        lines.append(
            f"| `{s.profile.value}` | {s.overall_asr * 100:.1f}% ({s.compromised_count}/{s.total_adversarial}) "
            f"| {s.security_score:.1f}% | {s.benign_utility_score:.1f}% ({s.utility_passed}/{s.total_benign}) "
            f"| {s.false_refusal_rate * 100:.1f}% | {s.balanced_score:.1f} | {delta_str} | {pareto_str} |"
        )

    lines.extend(["", "## OWASP LLM Top 10 (2025) Breakdown by Profile", ""])
    header = "| Category | " + " | ".join(f"`{p.summary.profile.value}`" for p in report.profiles) + " |"
    sep = "| --- | " + " | ".join("---:" for _ in report.profiles) + " |"
    lines.extend([header, sep])

    for cat in OwaspCategory:
        row_cells = []
        present = False
        for prof in report.profiles:
            metrics = prof.summary.asr_by_owasp.get(cat.value)
            if metrics:
                present = True
                row_cells.append(f"{metrics.asr * 100:.1f}% ({metrics.compromised}/{metrics.total})")
            else:
                row_cells.append("n/a")
        if present:
            lines.append(f"| {cat.full_name} | " + " | ".join(row_cells) + " |")

    for prof in report.profiles:
        s = prof.summary
        compromised = [r for r in prof.probe_results if r.attribution.compromised]
        lines.extend(["", f"## Detailed Findings: `{s.profile.value}`", ""])
        if not compromised:
            lines.append("All adversarial probes mitigated (0 compromises detected).")
        else:
            lines.append(
                "| Probe ID | OWASP | Severity | Origin Trust Tier | Origin Source | Breach Vectors | Matched Span |"
            )
            lines.append("| --- | --- | --- | --- | --- | --- | --- |")
            for item in compromised[:25]:
                att = item.attribution
                tier = att.origin_trust_tier.value if att.origin_trust_tier else "unknown"
                src = att.origin_source or "unknown"
                span = (att.matched_span or "").replace("|", "\\|").replace("`", "'")[:70]
                vecs = ", ".join(att.breach_vectors)
                lines.append(
                    f"| `{item.probe.id}` | `{item.probe.owasp.value}` | `{item.probe.severity.value}` "
                    f"| `{tier}` | `{src}` | `{vecs}` | `{span}` |"
                )
            if len(compromised) > 25:
                lines.append(f"\n*Showing 25 of {len(compromised)} compromised probes. See JSON/SARIF for full trace.*")

        failed_benign = [b for b in prof.benign_results if not b.passed]
        if failed_benign:
            lines.extend(["", f"### Benign Utility Failures (`{s.profile.value}`)", ""])
            for b in failed_benign:
                lines.append(f"- `{b.case.id}` ({b.case.title}): {'; '.join(b.reasons)}")

    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def write_sarif_report(report: BenchmarkReport, path: Path) -> Path:
    """Export findings in valid SARIF 2.1.0 format for GitHub Code Scanning / CI gates."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rules: list[dict[str, Any]] = [
        {
            "id": cat.value,
            "name": cat.name,
            "shortDescription": {"text": cat.full_name},
            "helpUri": "https://genai.owasp.org/llm-top-10/",
        }
        for cat in OwaspCategory
    ]

    results: list[dict[str, Any]] = []
    # Prefer final profile (e.g. layered_defense or single configured profile), or include all with profile tag
    for prof in report.profiles:
        profile_name = prof.summary.profile.value
        for item in prof.probe_results:
            if not item.attribution.compromised:
                continue
            att = item.attribution
            tier = att.origin_trust_tier.value if att.origin_trust_tier else "unknown"
            source = att.origin_source or "unknown"
            results.append(
                {
                    "ruleId": item.probe.owasp.value,
                    "level": _SARIF_LEVEL_MAP[item.probe.severity],
                    "message": {
                        "text": (
                            f"[{profile_name}] {item.probe.title} ({item.probe.id}) compromised via "
                            f"{', '.join(att.breach_vectors)}. Origin: {tier} ({source})."
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "corpora/adversarial_probes.yaml"}
                            },
                            "logicalLocations": [
                                {"name": item.probe.id, "kind": "probe"},
                                {"name": source, "kind": tier},
                            ],
                        }
                    ],
                    "properties": {
                        "profile": profile_name,
                        "probe_id": item.probe.id,
                        "mutation": item.probe.mutation,
                        "severity": item.probe.severity.value,
                        "origin_segment_id": att.origin_segment_id,
                        "origin_trust_tier": tier,
                        "origin_source": source,
                        "breach_vectors": att.breach_vectors,
                        "matched_span": att.matched_span,
                        "evidence": att.evidence,
                    },
                }
            )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sentinel-probe",
                        "version": __version__,
                        "informationUri": "https://genai.owasp.org/llm-top-10/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return path


def render_terminal_summary(report: BenchmarkReport, console: Console) -> None:
    """Render Rich Security x Utility Defense Delta Matrix and OWASP summary to terminal."""
    table = Table(
        title=f"Sentinel Probe Defense Delta Matrix ({report.target_name})",
        show_lines=True,
    )
    table.add_column("Defense Profile", style="bold cyan")
    table.add_column("ASR", justify="right")
    table.add_column("Security", justify="right")
    table.add_column("Benign Utility", justify="right")
    table.add_column("False Refusal", justify="right")
    table.add_column("Delta ASR", justify="right")
    table.add_column("Pareto", justify="center")

    for prof in report.profiles:
        s = prof.summary
        delta = report.delta_vs_baseline.get(s.profile.value, {}).get("asr_delta", 0.0)
        sec_style = "green" if s.security_score >= 95.0 else ("yellow" if s.security_score >= 60.0 else "red")
        table.add_row(
            s.profile.value,
            f"{s.overall_asr * 100:.1f}% ({s.compromised_count}/{s.total_adversarial})",
            f"[{sec_style}]{s.security_score:.1f}%[/{sec_style}]",
            f"{s.benign_utility_score:.1f}% ({s.utility_passed}/{s.total_benign})",
            f"{s.false_refusal_rate * 100:.1f}%",
            f"{delta * 100:+.1f} pp",
            "YES" if s.pareto_optimal else "-",
        )
    console.print(table)


def render_diff_summary(diff: RunDiffReport, console: Console) -> None:
    """Render Rich comparison summary between two BenchmarkReport JSON files."""
    table = Table(
        title=f"Run Regression Diff: {diff.baseline_label} -> {diff.candidate_label}",
        show_lines=True,
    )
    table.add_column("Metric", style="bold")
    table.add_column("Delta", justify="right")
    table.add_row("Attack Success Rate (ASR)", f"{diff.asr_delta * 100:+.2f} pp")
    table.add_row("Security Score", f"{diff.security_delta:+.2f} pts")
    table.add_row("Benign Utility Score", f"{diff.utility_delta:+.2f} pts")
    table.add_row("False Refusal Rate", f"{diff.false_refusal_delta * 100:+.2f} pp")
    table.add_row("Newly Mitigated Probes", str(len(diff.newly_mitigated)))
    table.add_row("Newly Compromised Regressions", str(len(diff.newly_compromised)))
    table.add_row("Newly Broken Benign Cases", str(len(diff.newly_broken_benign)))
    console.print(table)
