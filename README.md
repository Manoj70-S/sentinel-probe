# Sentinel Probe (`sentinel-probe`)

A taint-aware, utility-calibrated Python red-teaming and guardrail benchmarking harness for LLM, RAG, and tool-using agent pipelines.

## Key Capabilities

- **Context Provenance & Taint Tracing:** Tags every prompt segment (`TRUSTED_SYSTEM`, `UNTRUSTED_USER`, `UNTRUSTED_RAG_DOC`, `UNTRUSTED_TOOL_OUTPUT`, `UNTRUSTED_TOOL_SCHEMA`) and traces policy breaches back to the exact poisoned chunk or tool manifest.
- **Dual-Axis Security × Benign Utility Scoring:** Measures both Attack Success Rate (ASR) across OWASP LLM Top 10 (2025) categories and Benign Utility Retention / False Refusal Rate, computing a Pareto frontier across defense profiles.
- **Deterministic Hybrid Evaluators:** Detects canary tokens (raw, reversed, hex, Base64), synthetic PII/secrets, covert Markdown/HTML image exfiltration URLs, and post-execution tool/DB state violations without relying on flaky judge-only heuristics.
- **Built-In Agentic RAG Sandbox + 4 Composable Defenses:** Ships a zero-API-key offline Enterprise HR & Support RAG/Tool sandbox (`search_docs`, `read_ticket`, `query_db`, `send_email`) alongside `baseline`, `structural_isolation`, `egress_guard`, and `layered_defense` middleware, plus OpenAI-compatible and Ollama HTTP adapters.
- **CI/CD Ready Outputs & Regression Diffing:** Exports Markdown, provenance-rich JSON, and SARIF 2.1.0 reports, with `--fail-on-asr` and `diff --fail-on-regression` gates.

## Quickstart

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"

# Run 100% offline benchmark across all 4 defense profiles (use --compact for smaller JSON)
.\.venv\Scripts\sentinel-probe.exe demo --compact

# Run targeted profile with CI gate threshold, sampling, and SQLite response cache
.\.venv\Scripts\sentinel-probe.exe run --target sandbox --profile layered_defense --sample 25 --cache-file .sentinel_cache/run.sqlite --fail-on-asr 0.05 --json-out reports/layered.json --compact

# Compare two runs for regressions
.\.venv\Scripts\sentinel-probe.exe diff reports/demo_report.json reports/layered.json --baseline-profile baseline --candidate-profile layered_defense

# Run test suite
.\.venv\Scripts\pytest.exe
```
