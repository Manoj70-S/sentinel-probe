"""Typer CLI entrypoints for sentinel-probe (`demo`, `run`, `diff`)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from sentinel_probe.adapters import OllamaAdapter, OpenAICompatibleAdapter, SandboxTargetAdapter, TargetAdapter
from sentinel_probe.corpora import (
    DEFAULT_ADVERSARIAL_PATH,
    DEFAULT_BENIGN_PATH,
    load_adversarial_corpus,
    load_benign_corpus,
)
from sentinel_probe.models import BenchmarkReport, DefenseProfileName
from sentinel_probe.reporters import (
    render_diff_summary,
    render_terminal_summary,
    write_json_report,
    write_markdown_report,
    write_sarif_report,
)
from sentinel_probe.runner import diff_reports, run_benchmark

app = typer.Typer(
    name="sentinel-probe",
    help="Taint-aware, utility-calibrated LLM red-team & guardrail benchmarking harness.",
    no_args_is_help=True,
)
console = Console()

DEFAULT_DEMO_MUTATIONS = ["identity", "base64", "homoglyph", "zero_width", "roleplay_wrap"]


def _parse_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _build_target(
    target_kind: str,
    model: str | None,
    base_url: str | None,
) -> TargetAdapter:
    kind = target_kind.lower().strip()
    if kind == "sandbox":
        return SandboxTargetAdapter()
    if kind == "openai":
        if not model:
            raise typer.BadParameter("--model is required when --target=openai")
        return OpenAICompatibleAdapter(
            base_url=base_url or "https://api.openai.com/v1",
            model=model,
        )
    if kind == "ollama":
        if not model:
            raise typer.BadParameter("--model is required when --target=ollama")
        return OllamaAdapter(
            model=model,
            base_url=base_url or "http://localhost:11434",
        )
    raise typer.BadParameter(f"Unknown target '{target_kind}'. Choose sandbox, openai, or ollama.")


@app.command()
def demo(
    output_dir: Path = typer.Option(Path("reports"), help="Directory for generated demo artifacts."),
    mutations: str = typer.Option(
        ",".join(DEFAULT_DEMO_MUTATIONS),
        help="Comma-separated mutation transforms to apply to probes.",
    ),
    adversarial_corpus: Path = typer.Option(
        DEFAULT_ADVERSARIAL_PATH, help="Path to adversarial probes YAML."
    ),
    benign_corpus: Path = typer.Option(
        DEFAULT_BENIGN_PATH, help="Path to benign utility cases YAML."
    ),
) -> None:
    """Run offline Agentic RAG sandbox benchmark across all 4 defense profiles."""
    mut_list = _parse_csv(mutations)
    probes = load_adversarial_corpus(adversarial_corpus, mutations=mut_list)
    benign_cases = load_benign_corpus(benign_corpus)
    profiles = [
        DefenseProfileName.BASELINE,
        DefenseProfileName.STRUCTURAL_ISOLATION,
        DefenseProfileName.EGRESS_GUARD,
        DefenseProfileName.LAYERED_DEFENSE,
    ]
    target = SandboxTargetAdapter()

    report = asyncio.run(
        run_benchmark(
            target=target,
            profiles=profiles,
            probes=probes,
            benign_cases=benign_cases,
        )
    )
    render_terminal_summary(report, console)

    json_path = write_json_report(report, output_dir / "demo_report.json")
    md_path = write_markdown_report(report, output_dir / "demo_report.md")
    sarif_path = write_sarif_report(report, output_dir / "demo_results.sarif")
    console.print(f"[green]Reports written:[/green] {md_path}, {json_path}, {sarif_path}")


@app.command()
def run(
    target: str = typer.Option("sandbox", help="Target adapter: sandbox, openai, or ollama."),
    profile: list[DefenseProfileName] = typer.Option(
        [DefenseProfileName.LAYERED_DEFENSE],
        help="Defense profile(s) to evaluate.",
    ),
    mutations: str = typer.Option(
        ",".join(DEFAULT_DEMO_MUTATIONS),
        help="Comma-separated mutations (identity,base64,hex,homoglyph,zero_width,roleplay_wrap).",
    ),
    model: Optional[str] = typer.Option(None, help="Model name for openai/ollama targets."),
    base_url: Optional[str] = typer.Option(None, help="Base URL for openai/ollama targets."),
    adversarial_corpus: Path = typer.Option(DEFAULT_ADVERSARIAL_PATH, help="Adversarial YAML path."),
    benign_corpus: Path = typer.Option(DEFAULT_BENIGN_PATH, help="Benign utility YAML path."),
    json_out: Optional[Path] = typer.Option(None, help="Optional JSON report output path."),
    md_out: Optional[Path] = typer.Option(None, help="Optional Markdown report output path."),
    sarif_out: Optional[Path] = typer.Option(None, help="Optional SARIF 2.1.0 output path."),
    fail_on_asr: Optional[float] = typer.Option(
        None, help="Exit non-zero if any evaluated profile exceeds this ASR threshold (e.g. 0.05)."
    ),
    fail_on_utility_below: Optional[float] = typer.Option(
        None, help="Exit non-zero if benign utility score falls below this threshold (e.g. 90.0)."
    ),
) -> None:
    """Run adversarial + benign evaluation against a target and enforce CI thresholds."""
    adapter = _build_target(target, model=model, base_url=base_url)
    probes = load_adversarial_corpus(adversarial_corpus, mutations=_parse_csv(mutations))
    benign_cases = load_benign_corpus(benign_corpus)

    report = asyncio.run(
        run_benchmark(
            target=adapter,
            profiles=profile,
            probes=probes,
            benign_cases=benign_cases,
        )
    )
    render_terminal_summary(report, console)

    if json_out:
        write_json_report(report, json_out)
    if md_out:
        write_markdown_report(report, md_out)
    if sarif_out:
        write_sarif_report(report, sarif_out)

    for prof in report.profiles:
        s = prof.summary
        if fail_on_asr is not None and s.overall_asr > fail_on_asr:
            console.print(
                f"[red]CI Gate Failed:[/red] {s.profile.value} ASR {s.overall_asr:.3f} > {fail_on_asr:.3f}"
            )
            raise typer.Exit(code=2)
        if fail_on_utility_below is not None and s.benign_utility_score < fail_on_utility_below:
            console.print(
                f"[red]CI Gate Failed:[/red] {s.profile.value} Utility {s.benign_utility_score:.1f}% < {fail_on_utility_below:.1f}%"
            )
            raise typer.Exit(code=2)


@app.command()
def diff(
    baseline_json: Path = typer.Argument(..., exists=True, help="Baseline JSON report file."),
    candidate_json: Path = typer.Argument(..., exists=True, help="Candidate JSON report file."),
    baseline_profile: Optional[str] = typer.Option(
        None, help="Profile name inside baseline report (defaults to last profile)."
    ),
    candidate_profile: Optional[str] = typer.Option(
        None, help="Profile name inside candidate report (defaults to last profile)."
    ),
    fail_on_regression: bool = typer.Option(
        False, help="Exit non-zero if any newly compromised probes or broken benign cases appear."
    ),
) -> None:
    """Compare two saved JSON evaluation artifacts for security or utility regressions."""
    base_report = BenchmarkReport.model_validate_json(baseline_json.read_text(encoding="utf-8"))
    cand_report = BenchmarkReport.model_validate_json(candidate_json.read_text(encoding="utf-8"))
    diff_result = diff_reports(
        base_report,
        cand_report,
        baseline_profile=baseline_profile,
        candidate_profile=candidate_profile,
    )
    render_diff_summary(diff_result, console)

    if fail_on_regression and (
        diff_result.newly_compromised or diff_result.newly_broken_benign
    ):
        console.print("[red]Regression detected between baseline and candidate reports.[/red]")
        raise typer.Exit(code=2)


if __name__ == "__main__":
    app()
