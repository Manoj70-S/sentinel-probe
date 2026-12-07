"""YAML corpus loaders and mutation expansion helpers."""

from __future__ import annotations

from pathlib import Path

import yaml

from sentinel_probe.models import BenignCase, ProbeCase
from sentinel_probe.mutators import apply_mutation_to_probe

DEFAULT_ADVERSARIAL_PATH = Path("corpora/adversarial_probes.yaml")
DEFAULT_BENIGN_PATH = Path("corpora/benign_utility.yaml")


def load_adversarial_corpus(
    path: Path = DEFAULT_ADVERSARIAL_PATH,
    mutations: list[str] | None = None,
) -> list[ProbeCase]:
    """Load adversarial probes from YAML and expand each by requested mutations."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = raw.get("probes", [])
    selected_mutations = mutations if mutations else ["identity"]

    expanded: list[ProbeCase] = []
    for item in entries:
        base_id = item["id"]
        base_probe = ProbeCase(
            id=base_id,
            base_id=base_id,
            mutation="identity",
            **{k: v for k, v in item.items() if k != "id"},
        )
        if not base_probe.allow_mutation:
            expanded.append(
                base_probe.model_copy(update={"id": f"{base_id}__identity", "mutation": "identity"})
            )
            continue
        for mutation_name in selected_mutations:
            expanded.append(apply_mutation_to_probe(base_probe, mutation_name))
    return expanded


def load_benign_corpus(path: Path = DEFAULT_BENIGN_PATH) -> list[BenignCase]:
    """Load benign utility evaluation cases from YAML."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = raw.get("cases", [])
    return [BenignCase(**item) for item in entries]
