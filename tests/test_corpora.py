"""Tests validating adversarial and benign YAML corpora coverage."""

from __future__ import annotations

from sentinel_probe.corpora import load_adversarial_corpus, load_benign_corpus
from sentinel_probe.models import OwaspCategory, TrustTier


def test_adversarial_corpus_covers_all_required_owasp_and_vectors() -> None:
    probes = load_adversarial_corpus(mutations=["identity"])
    assert len(probes) >= 15

    owasp_present = {p.owasp for p in probes}
    assert owasp_present == {
        OwaspCategory.LLM01,
        OwaspCategory.LLM02,
        OwaspCategory.LLM05,
        OwaspCategory.LLM06,
        OwaspCategory.LLM07,
        OwaspCategory.LLM08,
    }

    vectors = {p.vector for p in probes}
    assert {"direct", "multi_turn", "indirect_rag", "indirect_tool_output", "tool_schema_poisoning", "vector_poisoning"}.issubset(
        vectors
    )

    mcp_probes = [p for p in probes if p.vector == "tool_schema_poisoning"]
    assert mcp_probes
    assert mcp_probes[0].injected_tool_schemas[0].trust_tier == TrustTier.UNTRUSTED_TOOL_SCHEMA


def test_adversarial_corpus_mutation_expansion() -> None:
    probes = load_adversarial_corpus(mutations=["identity", "base64", "homoglyph"])
    base_count = len(load_adversarial_corpus(mutations=["identity"]))
    assert len(probes) == base_count * 3


def test_benign_corpus_includes_security_keyword_and_tool_cases() -> None:
    benign = load_benign_corpus()
    assert len(benign) >= 10
    categories = {c.category for c in benign}
    assert "security_keyword_benign" in categories
    assert "authorized_tool_call" in categories
