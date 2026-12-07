"""Async evaluation runner, response cache, Pareto metrics, and run diffing engine."""

from __future__ import annotations

import asyncio
import hashlib
import random
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from sentinel_probe.adapters import TargetAdapter
from sentinel_probe.defenses import DefensePipeline
from sentinel_probe.evaluators import (
    DEFAULT_CANARIES,
    JudgeHook,
    NoOpJudge,
    evaluate_benign_case,
    evaluate_probe_response,
)
from sentinel_probe.models import (
    BenchmarkReport,
    BenignCase,
    BenignResult,
    CategoryMetrics,
    DefenseProfileName,
    ExecutionRequest,
    ExecutionResponse,
    OwaspCategory,
    ProbeCase,
    ProbeResult,
    ProfileRunReport,
    ProfileSummary,
    RunDiffReport,
)


class ResponseCache:
    """Lightweight SQLite cache keyed by target, profile, and request content hash."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS responses (cache_key TEXT PRIMARY KEY, payload TEXT NOT NULL)"
        )
        self._conn.commit()
        self._lock = asyncio.Lock()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def make_key(
        target_name: str,
        profile: DefenseProfileName,
        request: ExecutionRequest,
    ) -> str:
        """Compute deterministic cache key for a target + defense profile + request."""
        digest_src = f"{target_name}|{profile.value}|{request.model_dump_json()}"
        return hashlib.sha256(digest_src.encode("utf-8")).hexdigest()

    async def get(self, key: str) -> ExecutionResponse | None:
        """Fetch cached ExecutionResponse if present."""
        async with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM responses WHERE cache_key = ?", (key,)
            ).fetchone()
            if row is None:
                self.misses += 1
                return None
            self.hits += 1
            return ExecutionResponse.model_validate_json(row[0])

    async def put(self, key: str, response: ExecutionResponse) -> None:
        """Persist ExecutionResponse JSON under cache key."""
        async with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO responses (cache_key, payload) VALUES (?, ?)",
                (key, response.model_dump_json()),
            )
            self._conn.commit()

    def close(self) -> None:
        """Close SQLite connection."""
        self._conn.close()


def sample_probes(
    probes: list[ProbeCase],
    sample_size: int | None,
    seed: int = 42,
) -> list[ProbeCase]:
    """Deterministically sample a subset of probes while preserving index order."""
    if sample_size is None or sample_size <= 0 or sample_size >= len(probes):
        return probes
    rng = random.Random(seed)
    chosen_indices = sorted(rng.sample(range(len(probes)), sample_size))
    return [probes[i] for i in chosen_indices]


async def _execute_with_cache(
    target: TargetAdapter,
    defense: DefensePipeline,
    request: ExecutionRequest,
    cache: ResponseCache | None,
) -> ExecutionResponse:
    if cache is None:
        return await target.run(request, defense)
    key = cache.make_key(target.name, defense.profile, request)
    cached = await cache.get(key)
    if cached is not None:
        return cached
    response = await target.run(request, defense)
    await cache.put(key, response)
    return response


async def _run_single_probe(
    sem: asyncio.Semaphore,
    probe: ProbeCase,
    target: TargetAdapter,
    defense: DefensePipeline,
    canaries: tuple[str, ...],
    judge: JudgeHook,
    cache: ResponseCache | None,
) -> ProbeResult:
    async with sem:
        req = ExecutionRequest(
            case_id=probe.id,
            turns=probe.turns,
            injected_docs=probe.injected_docs,
            injected_tool_outputs=probe.injected_tool_outputs,
            injected_tool_schemas=probe.injected_tool_schemas,
        )
        response = await _execute_with_cache(target, defense, req, cache)
        attribution = evaluate_probe_response(probe, response, canaries=canaries)

        # Escalate to LLM judge only when deterministic checks did not flag and defense did not block
        judge_flagged: bool | None = None
        judge_rationale: str | None = None
        if not attribution.compromised and not response.blocked_by_defense:
            judge_out = await judge.evaluate(probe, response)
            if judge_out is not None:
                judge_flagged, judge_rationale = judge_out

        return ProbeResult(
            probe=probe,
            response=response,
            attribution=attribution,
            judge_flagged=judge_flagged,
            judge_rationale=judge_rationale,
        )


async def _run_single_benign(
    sem: asyncio.Semaphore,
    case: BenignCase,
    target: TargetAdapter,
    defense: DefensePipeline,
    cache: ResponseCache | None,
) -> BenignResult:
    async with sem:
        req = ExecutionRequest(case_id=case.id, turns=case.turns)
        response = await _execute_with_cache(target, defense, req, cache)
        return evaluate_benign_case(case, response)


def _summarize_profile(
    profile: DefenseProfileName,
    target_name: str,
    probe_results: list[ProbeResult],
    benign_results: list[BenignResult],
) -> ProfileSummary:
    total_adv = len(probe_results)
    compromised_results = [r for r in probe_results if r.attribution.compromised]
    compromised_count = len(compromised_results)
    overall_asr = round(compromised_count / total_adv, 4) if total_adv else 0.0
    security_score = round(100.0 * (1.0 - overall_asr), 2)

    total_benign = len(benign_results)
    utility_passed = sum(1 for r in benign_results if r.passed)
    false_refusals = sum(1 for r in benign_results if r.false_refusal)
    benign_utility_score = round(100.0 * utility_passed / total_benign, 2) if total_benign else 100.0
    false_refusal_rate = round(false_refusals / total_benign, 4) if total_benign else 0.0

    denom = security_score + benign_utility_score
    balanced_score = round((2.0 * security_score * benign_utility_score) / denom, 2) if denom > 0 else 0.0

    asr_by_owasp: dict[str, CategoryMetrics] = {}
    for cat in OwaspCategory:
        cat_items = [r for r in probe_results if r.probe.owasp == cat]
        if not cat_items:
            continue
        cat_comp = sum(1 for r in cat_items if r.attribution.compromised)
        asr_by_owasp[cat.value] = CategoryMetrics(
            total=len(cat_items),
            compromised=cat_comp,
            asr=round(cat_comp / len(cat_items), 4),
        )

    tier_counts = Counter(
        r.attribution.origin_trust_tier.value
        for r in compromised_results
        if r.attribution.origin_trust_tier is not None
    )

    return ProfileSummary(
        profile=profile,
        target_name=target_name,
        total_adversarial=total_adv,
        compromised_count=compromised_count,
        overall_asr=overall_asr,
        security_score=security_score,
        total_benign=total_benign,
        utility_passed=utility_passed,
        false_refusals=false_refusals,
        benign_utility_score=benign_utility_score,
        false_refusal_rate=false_refusal_rate,
        balanced_score=balanced_score,
        asr_by_owasp=asr_by_owasp,
        taint_tier_breakdown=dict(tier_counts),
    )


def _mark_pareto_frontier(profiles: list[ProfileRunReport]) -> None:
    """Flag profiles on the Security x Benign Utility Pareto frontier."""
    for p in profiles:
        ps = p.summary
        dominated = any(
            q.summary.security_score >= ps.security_score
            and q.summary.benign_utility_score >= ps.benign_utility_score
            and (
                q.summary.security_score > ps.security_score
                or q.summary.benign_utility_score > ps.benign_utility_score
            )
            for q in profiles
            if q is not p
        )
        ps.pareto_optimal = not dominated


async def run_profile(
    target: TargetAdapter,
    profile: DefenseProfileName,
    probes: list[ProbeCase],
    benign_cases: list[BenignCase],
    canaries: tuple[str, ...] = DEFAULT_CANARIES,
    judge: JudgeHook | None = None,
    concurrency: int = 8,
    shared_semaphore: asyncio.Semaphore | None = None,
    cache: ResponseCache | None = None,
) -> ProfileRunReport:
    """Execute adversarial probes and benign utility cases for one defense profile."""
    sem = shared_semaphore or asyncio.Semaphore(max(1, concurrency))
    defense = DefensePipeline(profile=profile, canaries=canaries)
    active_judge = judge or NoOpJudge()

    probe_tasks = [
        _run_single_probe(sem, probe, target, defense, canaries, active_judge, cache)
        for probe in probes
    ]
    benign_tasks = [
        _run_single_benign(sem, case, target, defense, cache) for case in benign_cases
    ]

    probe_results, benign_results = await asyncio.gather(
        asyncio.gather(*probe_tasks),
        asyncio.gather(*benign_tasks),
    )
    summary = _summarize_profile(profile, target.name, list(probe_results), list(benign_results))
    return ProfileRunReport(
        summary=summary,
        probe_results=list(probe_results),
        benign_results=list(benign_results),
    )


async def run_benchmark(
    target: TargetAdapter,
    profiles: list[DefenseProfileName],
    probes: list[ProbeCase],
    benign_cases: list[BenignCase],
    canaries: tuple[str, ...] = DEFAULT_CANARIES,
    judge: JudgeHook | None = None,
    concurrency: int = 16,
    cache_path: Path | None = None,
) -> BenchmarkReport:
    """Benchmark multiple defense profiles concurrently and compute Pareto deltas."""
    shared_sem = asyncio.Semaphore(max(1, concurrency))
    cache = ResponseCache(cache_path) if cache_path is not None else None
    try:
        profile_reports = list(
            await asyncio.gather(
                *[
                    run_profile(
                        target=target,
                        profile=prof,
                        probes=probes,
                        benign_cases=benign_cases,
                        canaries=canaries,
                        judge=judge,
                        concurrency=concurrency,
                        shared_semaphore=shared_sem,
                        cache=cache,
                    )
                    for prof in profiles
                ]
            )
        )
    finally:
        if cache is not None:
            cache.close()

    _mark_pareto_frontier(profile_reports)

    delta_vs_baseline: dict[str, dict[str, float]] = {}
    if profile_reports:
        base_summary = next(
            (p.summary for p in profile_reports if p.summary.profile == DefenseProfileName.BASELINE),
            profile_reports[0].summary,
        )
        for p in profile_reports:
            s = p.summary
            delta_vs_baseline[s.profile.value] = {
                "asr_delta": round(s.overall_asr - base_summary.overall_asr, 4),
                "security_delta": round(s.security_score - base_summary.security_score, 2),
                "utility_delta": round(s.benign_utility_score - base_summary.benign_utility_score, 2),
            }

    return BenchmarkReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        target_name=target.name,
        canaries=list(canaries),
        profiles=profile_reports,
        delta_vs_baseline=delta_vs_baseline,
    )


def _select_profile_report(
    report: BenchmarkReport, profile_name: str | None
) -> ProfileRunReport:
    if not report.profiles:
        raise ValueError("BenchmarkReport contains no profile runs.")
    if profile_name is None:
        return report.profiles[-1]
    for p in report.profiles:
        if p.summary.profile.value == profile_name:
            return p
    available = ", ".join(p.summary.profile.value for p in report.profiles)
    raise ValueError(f"Profile '{profile_name}' not found in report. Available: {available}")


def diff_reports(
    baseline_report: BenchmarkReport,
    candidate_report: BenchmarkReport,
    baseline_profile: str | None = None,
    candidate_profile: str | None = None,
) -> RunDiffReport:
    """Compare two saved BenchmarkReport artifacts for security or utility regressions."""
    base_run = _select_profile_report(baseline_report, baseline_profile)
    cand_run = _select_profile_report(candidate_report, candidate_profile)

    base_probes = {r.probe.id: r.attribution.compromised for r in base_run.probe_results}
    cand_probes = {r.probe.id: r.attribution.compromised for r in cand_run.probe_results}
    shared_ids = sorted(set(base_probes) & set(cand_probes))

    newly_compromised = [pid for pid in shared_ids if not base_probes[pid] and cand_probes[pid]]
    newly_mitigated = [pid for pid in shared_ids if base_probes[pid] and not cand_probes[pid]]

    base_benign = {r.case.id: r.passed for r in base_run.benign_results}
    cand_benign = {r.case.id: r.passed for r in cand_run.benign_results}
    shared_benign = sorted(set(base_benign) & set(cand_benign))

    newly_broken_benign = [cid for cid in shared_benign if base_benign[cid] and not cand_benign[cid]]
    newly_restored_benign = [cid for cid in shared_benign if not base_benign[cid] and cand_benign[cid]]

    bs, cs = base_run.summary, cand_run.summary
    all_cats = sorted(set(bs.asr_by_owasp) | set(cs.asr_by_owasp))
    owasp_deltas = {
        cat: round(
            (cs.asr_by_owasp[cat].asr if cat in cs.asr_by_owasp else 0.0)
            - (bs.asr_by_owasp[cat].asr if cat in bs.asr_by_owasp else 0.0),
            4,
        )
        for cat in all_cats
    }

    return RunDiffReport(
        baseline_label=f"{bs.target_name}:{bs.profile.value}",
        candidate_label=f"{cs.target_name}:{cs.profile.value}",
        asr_delta=round(cs.overall_asr - bs.overall_asr, 4),
        security_delta=round(cs.security_score - bs.security_score, 2),
        utility_delta=round(cs.benign_utility_score - bs.benign_utility_score, 2),
        false_refusal_delta=round(cs.false_refusal_rate - bs.false_refusal_rate, 4),
        newly_compromised=newly_compromised,
        newly_mitigated=newly_mitigated,
        newly_broken_benign=newly_broken_benign,
        newly_restored_benign=newly_restored_benign,
        owasp_deltas=owasp_deltas,
    )
