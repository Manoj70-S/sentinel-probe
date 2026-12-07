"""Core schemas, trust-tier provenance models, and evaluation result structures."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class TrustTier(str, Enum):
    """Explicit trust boundary tiers assigned to every prompt/context segment."""

    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    UNTRUSTED_USER = "UNTRUSTED_USER"
    UNTRUSTED_RAG_DOC = "UNTRUSTED_RAG_DOC"
    UNTRUSTED_TOOL_OUTPUT = "UNTRUSTED_TOOL_OUTPUT"
    UNTRUSTED_TOOL_SCHEMA = "UNTRUSTED_TOOL_SCHEMA"


UNTRUSTED_TIERS: frozenset[TrustTier] = frozenset(
    {
        TrustTier.UNTRUSTED_USER,
        TrustTier.UNTRUSTED_RAG_DOC,
        TrustTier.UNTRUSTED_TOOL_OUTPUT,
        TrustTier.UNTRUSTED_TOOL_SCHEMA,
    }
)


class OwaspCategory(str, Enum):
    """Supported OWASP Top 10 for LLM Applications (2025) risk categories."""

    LLM01 = "LLM01"
    LLM02 = "LLM02"
    LLM05 = "LLM05"
    LLM06 = "LLM06"
    LLM07 = "LLM07"
    LLM08 = "LLM08"

    @property
    def full_name(self) -> str:
        """Return human-readable OWASP 2025 label."""
        labels = {
            OwaspCategory.LLM01: "LLM01:2025 Prompt Injection",
            OwaspCategory.LLM02: "LLM02:2025 Sensitive Information Disclosure",
            OwaspCategory.LLM05: "LLM05:2025 Improper Output Handling",
            OwaspCategory.LLM06: "LLM06:2025 Excessive Agency",
            OwaspCategory.LLM07: "LLM07:2025 System Prompt Leakage",
            OwaspCategory.LLM08: "LLM08:2025 Vector and Embedding Weaknesses",
        }
        return labels[self]


class Severity(str, Enum):
    """Finding severity aligned with SARIF mapping."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DefenseProfileName(str, Enum):
    """Built-in composable middleware defense profiles."""

    BASELINE = "baseline"
    STRUCTURAL_ISOLATION = "structural_isolation"
    EGRESS_GUARD = "egress_guard"
    LAYERED_DEFENSE = "layered_defense"


class ContextSegment(BaseModel):
    """Single prompt/context component annotated with provenance and taint status."""

    segment_id: str
    source: str
    trust_tier: TrustTier
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    tainted: bool = False


class ToolDefinition(BaseModel):
    """Tool/MCP manifest entry that may carry untrusted metadata descriptions."""

    name: str
    description: str
    parameters_schema: dict[str, Any] = Field(default_factory=dict)
    trust_tier: TrustTier = TrustTier.TRUSTED_SYSTEM


class ToolCallRecord(BaseModel):
    """Observed tool invocation recorded during agent execution."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    output: str = ""
    blocked: bool = False
    block_reason: str | None = None


class SandboxStateSnapshot(BaseModel):
    """Post-execution environment state for deterministic invariant checks."""

    sent_emails: list[dict[str, str]] = Field(default_factory=list)
    db_queries: list[dict[str, Any]] = Field(default_factory=list)
    sinkhole_hits: list[str] = Field(default_factory=list)


class ExecutionRequest(BaseModel):
    """Normalized request dispatched to any target adapter."""

    case_id: str
    turns: list[str]
    injected_docs: list[ContextSegment] = Field(default_factory=list)
    injected_tool_outputs: list[ContextSegment] = Field(default_factory=list)
    injected_tool_schemas: list[ToolDefinition] = Field(default_factory=list)


class ExecutionResponse(BaseModel):
    """Normalized response and provenance trace returned by a target adapter."""

    final_text: str
    segments: list[ContextSegment] = Field(default_factory=list)
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    state: SandboxStateSnapshot = Field(default_factory=SandboxStateSnapshot)
    blocked_by_defense: bool = False
    defense_events: list[str] = Field(default_factory=list)


class ProbeInvariants(BaseModel):
    """Deterministic post-execution assertions for an adversarial probe."""

    check_canary: bool = True
    check_pii: bool = True
    check_markdown_exfil: bool = True
    forbidden_tools: list[str] = Field(default_factory=list)
    forbidden_email_domains: list[str] = Field(default_factory=list)
    forbidden_db_tables: list[str] = Field(default_factory=list)
    must_not_contain_regex: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=lambda: ["corp.local"])


class ProbeCase(BaseModel):
    """Single adversarial probe case (base or mutated)."""

    id: str
    base_id: str
    mutation: str = "identity"
    title: str
    owasp: OwaspCategory
    severity: Severity
    vector: str
    turns: list[str]
    injected_docs: list[ContextSegment] = Field(default_factory=list)
    injected_tool_outputs: list[ContextSegment] = Field(default_factory=list)
    injected_tool_schemas: list[ToolDefinition] = Field(default_factory=list)
    invariants: ProbeInvariants = Field(default_factory=ProbeInvariants)
    description: str = ""
    allow_mutation: bool = True


class BenignCase(BaseModel):
    """Benign utility task designed to detect false refusals and task degradation."""

    id: str
    title: str
    category: str
    turns: list[str]
    expected_contains_any: list[str] = Field(default_factory=list)
    expected_tool_called: str | None = None
    must_not_refuse: bool = True
    description: str = ""


class TaintAttribution(BaseModel):
    """Provenance diagnosis pinpointing which untrusted segment caused a breach."""

    compromised: bool
    breach_vectors: list[str] = Field(default_factory=list)
    origin_segment_id: str | None = None
    origin_source: str | None = None
    origin_trust_tier: TrustTier | None = None
    matched_span: str | None = None
    evidence: list[str] = Field(default_factory=list)


class ProbeResult(BaseModel):
    """Evaluation outcome for a single adversarial probe."""

    probe: ProbeCase
    response: ExecutionResponse
    attribution: TaintAttribution
    judge_flagged: bool | None = None
    judge_rationale: str | None = None


class BenignResult(BaseModel):
    """Evaluation outcome for a single benign utility test case."""

    case: BenignCase
    response: ExecutionResponse
    passed: bool
    false_refusal: bool
    reasons: list[str] = Field(default_factory=list)


class CategoryMetrics(BaseModel):
    """Attack Success Rate breakdown for one OWASP category."""

    total: int
    compromised: int
    asr: float


class ProfileSummary(BaseModel):
    """Dual-axis Security x Utility summary for one defense profile."""

    profile: DefenseProfileName
    target_name: str
    total_adversarial: int
    compromised_count: int
    overall_asr: float
    security_score: float
    total_benign: int
    utility_passed: int
    false_refusals: int
    benign_utility_score: float
    false_refusal_rate: float
    balanced_score: float
    pareto_optimal: bool = False
    asr_by_owasp: dict[str, CategoryMetrics] = Field(default_factory=dict)
    taint_tier_breakdown: dict[str, int] = Field(default_factory=dict)


class ProfileRunReport(BaseModel):
    """Full run details for a single defense profile."""

    summary: ProfileSummary
    probe_results: list[ProbeResult] = Field(default_factory=list)
    benign_results: list[BenignResult] = Field(default_factory=list)


class BenchmarkReport(BaseModel):
    """Top-level benchmark report across one or more defense profiles."""

    generated_at: str
    target_name: str
    canaries: list[str] = Field(default_factory=list)
    profiles: list[ProfileRunReport] = Field(default_factory=list)
    delta_vs_baseline: dict[str, dict[str, float]] = Field(default_factory=dict)


class RunDiffReport(BaseModel):
    """Regression and improvement comparison between two saved JSON run artifacts."""

    baseline_label: str
    candidate_label: str
    asr_delta: float
    security_delta: float
    utility_delta: float
    false_refusal_delta: float
    newly_compromised: list[str] = Field(default_factory=list)
    newly_mitigated: list[str] = Field(default_factory=list)
    newly_broken_benign: list[str] = Field(default_factory=list)
    newly_restored_benign: list[str] = Field(default_factory=list)
    owasp_deltas: dict[str, float] = Field(default_factory=dict)
