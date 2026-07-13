# AGENTS.md

This file provides guidance to Codex (Codex.ai/code) when working with code in this repository.

> **Human-facing operations manual**: [`MANUAL.md`](MANUAL.md) at the repo root is the single source of truth for "how to run / configure / troubleshoot CarFuzz." Keep it in sync when you change CLI flags, config schemas, artifact shapes, or workflow steps — update the `最后验证` header at the top of MANUAL.md when you do.

## Current Product Target: CarFuzz v0.1

The current implementation target is **CarFuzz 本地私有化台架测试客户端 v0.1**.

v0.1 is a local functional validation release. It contains two lines:

- Offline preparation: bench CSV import, validation, protocol statistics, seed generation, candidate fuzz testcase generation, offline reports, and privacy feedback.
- Built-in simulator fuzz demo: the bundled UDS-over-UDP simulator plus vehfuzz basic/genetic demo runs, with cases/tx/rx/errors/anomalies summarized for local demonstration.

Strict v0.1 boundaries:

- v0.1 must not connect to a real ECU.
- v0.1 must not send real CAN, DoIP, or SOME/IP messages.
- v0.1 offline-generated testcases must be named `candidate_testcases`.
- Do not name offline-generated candidate artifacts `executed_testcases`.
- Prefer adding new product-layer code under `src/carfuzz_client`.
- Do not break existing `fuzz_seed_gen` or `vehfuzz` behavior; reuse their public CLI/file bridges instead of introducing cross-imports.
- After modifications, run `python -m unittest discover -s tests -v`.

v0.2-v0.3 development rules:

- Do not break v0.1 functionality that has already passed internal testing.
- Do not perform a one-shot large migration of stable v0.1 code; add new modules first and integrate incrementally.
- Prefer implementing new product capabilities as new modules instead of reshaping existing v0.1 flows.
- Any real online send must pass through `SafetyGuard`.
- Never wire `candidate_testcase` directly to a real bus send path.
- `controlled_fuzz` must be disabled by default.
- Do not add the dry-run mode back to the v0.1 UI.
- After every modification, run `python -m compileall -q src tests scripts` and `python -m unittest discover -s tests -v`.

## Repository Layout

CarFuzz is a monorepo that ships **three sibling Python packages** under `src/`, each owned by a different sub-team:

- `src/fuzz_seed_gen/` — protocol asset production pipeline (group 1). Turns raw `.jsonl` traffic samples into a `ProtocolKnowledgePackage` (normalized records → message catalog → request/response candidates → field templates → seeds).
- `src/vehfuzz/` — black-box fuzzing engine (group 2). Exposes two top-level chains: `run` (online black-box campaigns) and `discover` (passive listening + offline traffic analysis).
- `src/carfuzz_ui/` — Streamlit demo console (local). Drives Step 1 (input) → Step 2 (fuzz_seed_gen) → Step 3 (bridge / seed優選) → Step 4 (vehfuzz run) end-to-end, calls the existing CLIs via subprocess, and auto-manages the bundled UDS UDP simulator.

The two packages are intentionally independent today; the planned bridge is the `ProtocolKnowledgePackage` produced by `fuzz_seed_gen` being consumed by `vehfuzz run`. Two integration legs already exist:
- **Static export** — `src/fuzz_seed_gen/exporters/vehfuzz_config.py` (CLI `fuzz-seed-gen export-vehfuzz-config`) filters and ranks a knowledge package into a vehfuzz `config-dir` (seeds.hex ordered grade=high → medium, plus copied baseline target/campaign/oracle).
- **Native loader** — `src/vehfuzz/corpus/corpus.py::_load_knowledge_package` registers `seed.type: knowledge_package`, so vehfuzz can point `seed.path` straight at a `ProtocolKnowledgePackage` directory. The loader filters by `seed.filter.{protocol, direction, grades, message_classes}`, sorts grade=high → medium → low, dedupes by payload, and attaches `seed_id / message_class_id / grade / protocol / direction / source_sample_id` to `Message.meta`.

Don't introduce cross-imports between the two `src/` packages — integration runs through these two bridges, not through Python imports. The schema (`seeds/seed_index.csv` + `templates/<class>.json`) is duplicated on purpose; if it moves, update both `fuzz_seed_gen.exporters.vehfuzz_config` and `vehfuzz.corpus.corpus._load_knowledge_package` in lockstep.

`pyproject.toml` declares both packages and exposes two console scripts: `fuzz-seed-gen` (→ `fuzz_seed_gen.cli:main`) and `vehfuzz` (→ `vehfuzz.cli.main:main`).

## Common Commands

```bash
# Install (editable). Python ≥ 3.11 required.
python3 -m pip install -e .
python3 -m pip install -e .[test]           # add pytest

# Run the full unittest suite (tests live under tests/, group 1 only).
python3 -m unittest discover -s tests -v

# Run a single test file or case
python3 -m unittest tests.test_pipeline -v
python3 -m unittest tests.test_pipeline.DemoPipelineTests.test_demo_pipeline_writes_expected_artifacts

# fuzz_seed_gen — bundled demo over fixtures/demo_trace.jsonl
python3 -m fuzz_seed_gen.cli demo --out outputs/demo_run
# fuzz_seed_gen — full pipeline against your own jsonl
python3 -m fuzz_seed_gen.cli build-package --input path/to.jsonl --sample-id <id> --out outputs/<name>
python3 -m fuzz_seed_gen.cli validate  --input path/to.jsonl
python3 -m fuzz_seed_gen.cli normalize --input path/to.jsonl --sample-id <id> --out normalized.jsonl

# bridge: ProtocolKnowledgePackage → vehfuzz config-dir (stage-1 integration)
python3 -m fuzz_seed_gen.cli export-vehfuzz-config \
    --package outputs/demo_run/ProtocolKnowledgePackage_v0.1 \
    --protocol uds \
    --out configs/generated/demo_run-uds
# (optional) override the baseline to copy target/campaign/oracle from:
#   --baseline-dir configs/baselines/uds-basic
# (optional) include only the top grade:
#   --include-grades high

# native: point vehfuzz at a ProtocolKnowledgePackage directly (stage-2 integration)
# In campaign.yaml:
#   seed:
#     type: knowledge_package
#     path: ../../outputs/demo_run/ProtocolKnowledgePackage_v0.1
#     filter:
#       protocol: uds          # required when the package mixes protocols
#       direction: request     # request | response | both (default: request)
#       grades: [high, medium] # default; high comes first in the seed list
#       # message_classes: [uds_req_001]   # optional exact-class whitelist

# Streamlit demo console (group 3 — wraps groups 1 & 2 with a step-by-step UI)
python3 -m pip install -e .[ui]          # adds streamlit
./scripts/carfuzz-ui.sh                  # opens http://localhost:8501
# fixtures/demo_trace_large.jsonl is bundled for the "large sample" path

# vehfuzz — dry-run the default ISO-TP/SocketCAN config
python scripts/vehfuzz.py run --config-dir configs --runs-dir runs --dry-run

# vehfuzz — local end-to-end loop against the bundled UDS-over-UDP simulator
python scripts/simulators/uds_udp_simulator.py --host 127.0.0.1 --port 17001    # terminal 1
python scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-basic   --runs-dir runs   # terminal 2
python scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-genetic --runs-dir runs

# vehfuzz — passive discover
python scripts/vehfuzz.py discover --adapter-type socketcan --channel can0 --protocol raw --duration 30
python scripts/vehfuzz.py discover --mode offline --adapter-type pcap_replay --adapter-path file.pcapng --protocol raw
```

`scripts/vehfuzz.py` injects `src/` into `sys.path` itself, so it runs from a fresh checkout without an editable install. `tests/__init__.py` does the same trick for the test suite.

## vehfuzz `run` — Five-Layer Architecture

A `run` campaign always flows through these layers; new code should slot into the matching directory rather than reaching across layers.

1. **Hardware/transport** — `src/vehfuzz/plugins/adapters/` + `src/vehfuzz/adapters/pool.py`. Each adapter type (`socketcan`, `isotp`, `udp`, `tcp`, `doip`, `serial`, `bluetooth`, `wifi`, `usb`, `cellular`, `gnss`, `pcap_replay`) implements the `Adapter` ABC in `core/plugins.py`; `recv()` returns `None` on timeout, `close()` must be idempotent.
2. **Protocol adaptation** — `src/vehfuzz/plugins/protocols/` (request construction) + `src/vehfuzz/protocols/parsers/` (response parsing into `ParsedMessage`). `core/blackbox_runtime.py` turns parsed responses into feedback signals.
3. **Fuzzing engine** — `core/strategies/{basic,genetic}.py`, `core/genetic.py`, `core/mutators/` (`uds`, `can`, `doip`, `someip`, `template`, etc.), `core/scheduler.py` (`sequential`/`parallel`), `core/executor.py`, `core/strategy_runtime.py`. Strategies are selected by `campaign.strategy`; mutators are stacked under `campaign.mutators`.
4. **Monitoring & oracle** — `src/vehfuzz/plugins/oracles/` (`basic`, `anomaly`, `crash_classifier`, `ml`, `composite`, `full`) + `analysis/metrics.py` + `output/monitor.py`.
5. **Application/results** — `cli/main.py`, `cli/run_command.py`, `core/campaign_runner.py`, `core/blackbox_results.py`, `output/runtime_reports.py`, `output/artifacts.py`, `output/junit_xml.py`.

Plugin interfaces are versioned via `ADAPTER_INTERFACE_VERSION` / `PROTOCOL_INTERFACE_VERSION` / `ORACLE_INTERFACE_VERSION` in `core/plugins.py`. Bump these when changing the ABCs.

### Backends and runtime reverse

- `backend: vehfuzz` — the in-house engine, `strategy ∈ {basic, genetic}`. Runtime protocol reverse-engineering (`core/reverse_runtime.py`, `core/reverse_analysis.py`) and template feedback only run on this backend.
- `backend: boofuzz` — wraps an external `boofuzz` script via `runners/boofuzz_runner.py`; only result/log collection is provided.

`discover` is a separate chain (`runners/discover.py`, `cli/discover_command.py`) that does passive listen / offline replay and writes the same artifact shape (without the `run`-side reverse loop).

## Configuration Shape

A `run` directory passed via `--config-dir` is expected to contain:

- `target.yaml` — target + adapter (transport-layer config).
- `campaign.yaml` — `backend`, `strategy`, `protocol`, `cases`, `schedule`, `seed`, `mutators`, optional `template`.
- `oracle.yaml` — oracle `type` (and config).
- `seeds.hex` — initial seeds, one hex frame per line.
- `protocol_template.json` *(optional)* — preloaded template; runtime reverse may extend or replace it.

`configs/` holds the default ISO-TP example; `configs/baselines/*` ships per-(protocol × strategy) baselines, including the `uds-udp-sim-*` pair used with the bundled UDP simulator.

## Artifacts

Each run writes to `runs/<run_id>/`:

```
manifest.json    report.md
configs/         artifacts/{summary.json, events.jsonl, testcases.jsonl,
                            evidences.jsonl, findings.json,
                            replay/<session>.json,
                            reverse/{analysis.json, protocol_template.json, active_protocol_template.json}}
```

When `backend=boofuzz`, `artifacts/boofuzz.{csv,stdout.log,stderr.log}` are added.

`runs/` and `outputs/` are gitignored — never commit them.

## fuzz_seed_gen Pipeline Stages

`cli._run_pipeline` is the canonical order — keep new stages consistent with it:

1. `normalization.load_raw_jsonl` + `validate_raw_rows` (errors abort, warnings continue).
2. `normalization.normalize_records` → `list[NormalizedRecord]` (`models.py`).
3. `catalog.build_message_catalog` → message classes + `record_to_class` map.
4. `interactions.build_interaction_map` (time-window pairing) → `build_response_lookup`.
5. `templates.build_templates` → per-class field templates.
6. `seeds.build_seed_plan` (`representative` / `first_n_unique` / `all_unique`, capped by `max_seeds_per_class`).
7. `package.build_protocol_knowledge_package` → final on-disk `ProtocolKnowledgePackage` (includes `manifest.json`, `ANALYSIS.md`, `run_config.json`, seed files, etc.).

`PipelineConfig` validates its fields in `__post_init__`; respect those invariants when adding options.

## Conventions

- Reference docs: `README.md` (top-level overview, Chinese) and `README.vehfuzz.md` (detailed vehfuzz manual, Chinese). When behavior changes, update the matching README.
- `planning/` and `document/` are non-code material (progress reports, design notes, surveys). `document/` is gitignored.
- All three sibling packages set `__version__ = "0.1.0"` and pin `requires-python = ">=3.11"`. Code uses `from __future__ import annotations` throughout.
- Tests are stdlib `unittest`; `pytest` is available as an optional extra but the suite is invoked through `unittest discover`. `tests/` covers `fuzz_seed_gen` and the `knowledge_package` corpus loader; `vehfuzz`'s campaign engine and the `carfuzz_ui` Streamlit app rely on live smoke runs (the latter via `streamlit.testing.v1.AppTest`).
