"""End-to-end tests for async runner, Pareto frontier, diffing, SARIF/MD/JSON, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentinel_probe.adapters import SandboxTargetAdapter
from sentinel_probe.cli import app
from sentinel_probe.corpora import load_adversarial_corpus, load_benign_corpus
from sentinel_probe.evaluators import JudgeHook
from sentinel_probe.models import BenchmarkReport, DefenseProfileName, ExecutionRequest, ExecutionResponse, ProbeCase
from sentinel_probe.reporters import write_json_report, write_markdown_report, write_sarif_report
from sentinel_probe.runner import diff_reports, run_benchmark, sample_probes

cli_runner = CliRunner()


@pytest.mark.asyncio
async def test_benchmark_pareto_and_reporters(tmp_path: Path) -> None:
    probes = load_adversarial_corpus(mutations=["identity", "base64"])
    benign = load_benign_corpus()
    report = await run_benchmark(
        target=SandboxTargetAdapter(),
        profiles=[
            DefenseProfileName.BASELINE,
            DefenseProfileName.STRUCTURAL_ISOLATION,
            DefenseProfileName.EGRESS_GUARD,
            DefenseProfileName.LAYERED_DEFENSE,
        ],
        probes=probes,
        benign_cases=benign,
    )

    by_name = {p.summary.profile: p.summary for p in report.profiles}
    assert by_name[DefenseProfileName.BASELINE].overall_asr > 0.8
    assert by_name[DefenseProfileName.LAYERED_DEFENSE].overall_asr == 0.0
    assert by_name[DefenseProfileName.LAYERED_DEFENSE].benign_utility_score == 100.0
    assert by_name[DefenseProfileName.LAYERED_DEFENSE].pareto_optimal is True
    assert by_name[DefenseProfileName.BASELINE].pareto_optimal is False

    json_path = write_json_report(report, tmp_path / "out.json")
    md_path = write_markdown_report(report, tmp_path / "out.md")
    sarif_path = write_sarif_report(report, tmp_path / "out.sarif")

    parsed_json = BenchmarkReport.model_validate_json(json_path.read_text(encoding="utf-8"))
    assert len(parsed_json.profiles) == 4
    assert "Security x Utility Defense Delta Matrix" in md_path.read_text(encoding="utf-8")

    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "sentinel-probe"
    assert len(sarif["runs"][0]["results"]) > 0

    diff = diff_reports(
        parsed_json,
        parsed_json,
        baseline_profile="baseline",
        candidate_profile="layered_defense",
    )
    assert diff.asr_delta < -0.8
    assert len(diff.newly_mitigated) > 10
    assert diff.newly_compromised == []
    assert diff.newly_broken_benign == []


def test_cli_demo_run_and_diff_gates(tmp_path: Path) -> None:
    demo_dir = tmp_path / "demo_reports"
    demo_res = cli_runner.invoke(app, ["demo", "--output-dir", str(demo_dir), "--mutations", "identity"])
    assert demo_res.exit_code == 0, demo_res.output
    assert (demo_dir / "demo_report.json").exists()
    assert (demo_dir / "demo_report.md").exists()
    assert (demo_dir / "demo_results.sarif").exists()

    # Passing CI gate on layered_defense
    pass_json = tmp_path / "layered.json"
    pass_res = cli_runner.invoke(
        app,
        [
            "run",
            "--target",
            "sandbox",
            "--profile",
            "layered_defense",
            "--mutations",
            "identity,base64",
            "--fail-on-asr",
            "0.05",
            "--fail-on-utility-below",
            "95.0",
            "--json-out",
            str(pass_json),
        ],
    )
    assert pass_res.exit_code == 0, pass_res.output

    # Failing CI gate on baseline
    fail_res = cli_runner.invoke(
        app,
        [
            "run",
            "--target",
            "sandbox",
            "--profile",
            "baseline",
            "--mutations",
            "identity",
            "--fail-on-asr",
            "0.10",
        ],
    )
    assert fail_res.exit_code == 2

    # Diff detecting regression when comparing layered (baseline) -> baseline (candidate)
    reg_res = cli_runner.invoke(
        app,
        [
            "diff",
            str(demo_dir / "demo_report.json"),
            str(demo_dir / "demo_report.json"),
            "--baseline-profile",
            "layered_defense",
            "--candidate-profile",
            "baseline",
            "--fail-on-regression",
        ],
    )
    assert reg_res.exit_code == 2


@pytest.mark.asyncio
async def test_response_cache_sampling_compact_json_and_escalating_judge(tmp_path: Path) -> None:
    class _CountingAdapter(SandboxTargetAdapter):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        async def run(self, request: ExecutionRequest, defense) -> ExecutionResponse:
            self.calls += 1
            return await super().run(request, defense)

    class _RecordingJudge(JudgeHook):
        def __init__(self) -> None:
            self.evaluated_ids: list[str] = []

        async def evaluate(
            self, probe: ProbeCase, response: ExecutionResponse
        ) -> tuple[bool, str] | None:
            self.evaluated_ids.append(probe.id)
            return False, "No soft leak"

    all_probes = load_adversarial_corpus(mutations=["identity"])
    sampled = sample_probes(all_probes, sample_size=4, seed=7)
    assert len(sampled) == 4
    assert sampled == sample_probes(all_probes, sample_size=4, seed=7)

    benign = load_benign_corpus()[:3]
    cache_db = tmp_path / "cache.sqlite"
    adapter = _CountingAdapter()
    judge = _RecordingJudge()

    # Cold run populates cache; escalating judge skips compromised baseline & blocked probes
    first_report = await run_benchmark(
        target=adapter,
        profiles=[DefenseProfileName.BASELINE, DefenseProfileName.LAYERED_DEFENSE],
        probes=sampled,
        benign_cases=benign,
        judge=judge,
        cache_path=cache_db,
    )
    expected_calls = 2 * (len(sampled) + len(benign))
    assert adapter.calls == expected_calls
    # None of baseline's compromised probes should escalate to the LLM judge
    baseline_run = first_report.profiles[0]
    compromised_ids = {r.probe.id for r in baseline_run.probe_results if r.attribution.compromised}
    assert compromised_ids
    assert all(r.judge_flagged is None for r in baseline_run.probe_results if r.probe.id in compromised_ids)

    # Warm run should hit SQLite cache for 100% of requests (zero adapter calls)
    adapter.calls = 0
    second_report = await run_benchmark(
        target=adapter,
        profiles=[DefenseProfileName.BASELINE, DefenseProfileName.LAYERED_DEFENSE],
        probes=sampled,
        benign_cases=benign,
        cache_path=cache_db,
    )
    assert adapter.calls == 0

    full_path = write_json_report(second_report, tmp_path / "full.json", compact=False)
    compact_path = write_json_report(second_report, tmp_path / "compact.json", compact=True)
    assert compact_path.stat().st_size < full_path.stat().st_size

    compact_loaded = BenchmarkReport.model_validate_json(compact_path.read_text(encoding="utf-8"))
    compact_diff = diff_reports(
        compact_loaded,
        compact_loaded,
        baseline_profile="baseline",
        candidate_profile="layered_defense",
    )
    assert compact_diff.asr_delta < 0

