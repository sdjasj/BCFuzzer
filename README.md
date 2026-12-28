# BCFuzzer

**BCFuzzer** is a general framework for detecting cross-node **Blockchain Configuration Bugs (BCBs)** through multi-scope configuration and workload interaction fuzzing.

BCFuzzer integrates three core components:
1. **Mutable Items Model (MIM) and Two-Stage Mutation Eligibility Identifier (MEI)** (`bcfuzzer/core/models.py`, `bcfuzzer/core/mutator.py`, `bcfuzzer/core/mei.py`): models typed configuration items and coupled option pairs across six deployment scopes, separating consistent from inconsistent options while routing post-parse startup crashes and CPU hangs directly to the Oracle.
2. **Two-Level Type-Aware Configuration Scheduler** (`bcfuzzer/core/scheduler.py`, `bcfuzzer/core/engine.py`): coordinates exploration and fuzzing workers over admitted placements and pairs each placement with category-matched least-tested workloads from $\mathcal{D} = \mathcal{T} \cup \mathcal{M} \cup \mathcal{L}$.
3. **Three-Dimensional Cross-Node BCB Oracle** (`bcfuzzer/oracle/bcb_oracle.py`, `bcfuzzer/oracle/reporter.py`): monitors honest peers for **Peer Failures**, **Progress Failures**, and **Transaction Failures**, archiving replayable telemetry bundles and raw logs.

Evaluated across **ChainMaker v2.3.10**, **FISCO BCOS v3.17.1**, **Go-Ethereum v1.17.11-unstable**, and **Aptos `main @134ece4e`**, BCFuzzer uncovered **20 previously unknown cross-node BCBs** (**18 fixed** and **2 confirmed**), finding 10x to 20x more bugs and achieving 31.6% to 88.1% higher live-node line coverage than four state-of-the-art configuration-testing tools (ECFuzz, ConfDiagDetector, ConfErr, and ConfTest).

---

## Repository Structure

```text
BCFuzzer/
├── README.md                              # Artifact overview and quickstart
├── Dockerfile                             # Reproducible Ubuntu 22.04 container
├── requirements.txt                       # Python dependencies
├── bcfuzzer/
│   ├── cli.py                             # CLI entrypoint (run | eval | list)
│   ├── core/                              # MIM, type-aware mutator, Two-Stage MEI, Two-Level Scheduler, engine, isolation utils
│   ├── adapters/                          # Narrow adapters for ChainMaker, FISCO BCOS, Go-Ethereum, and Aptos
│   ├── schemas/                           # Typed configuration schemas & interaction corpora (T, M, L)
│   ├── oracle/                            # Three-dimensional BCB Oracle & evidence reporter
│   ├── eval/                              # Baseline adapters, RQ1-RQ4 runners, 2-hour coverage & ablation scripts
│   ├── tools/                             # Native Go & Rust workload helpers (ETH/72 blob peer, Aptos tx & loadgen)
│   └── tests/                             # Unit tests for MIM, Mutator, MEI, Scheduler, and Oracle
├── bugs/
│   └── BUG_CATALOG.md                     # Catalog and archived evidence index for all 20 confirmed/fixed BCBs (Table 1)
├── results/
│   ├── rq1_rq2_rq4_20bugs/                # Archived findings, raw logs, /proc telemetry & single-variable controls
│   ├── coverage_2h/                       # Equal-budget 2-hour live-node coverage JSON summaries across 4 platforms
│   └── rq3_mei/                           # MEI admission pruning ablation traces
├── scripts/
│   └── regenerate_tables_and_figures.py   # Regenerates Tables 2-5 and Figures 8 & 11 directly from results/
└── docs/
    ├── ENVIRONMENT.md                     # Pinned upstream commits, toolchains, and binary build steps
    └── ARTIFACT.md                        # Step-by-step artifact evaluation instructions
```

---

## Summary of Main Results

### RQ1 & RQ2: Detected BCBs and Live-Node Line Coverage (Tables 1-3)

| Tool | Detected BCBs | FISCO BCOS Lines | Go-Ethereum Lines | ChainMaker Lines | Aptos Lines | Total Lines |
|---|---:|---:|---:|---:|---:|---:|
| **BCFuzzer** | **20 / 20** | **24,563** | **34,995** | **49,852** | **93,140** | **202,550** |
| ECFuzz | 1 / 20 | 17,938 | 18,601 | 27,758 | 69,531 | 133,828 |
| ConfTest | 1 / 20 | 18,357 | 18,535 | 24,323 | 69,124 | 130,339 |
| ConfErr | 2 / 20 | 18,668 | 18,562 | 18,633 | 70,154 | 126,017 |
| ConfDiagDetector | 2 / 20 | 17,698 | 18,572 | 19,109 | 70,226 | 125,605 |

### RQ3 & RQ4: Component Ablation Studies (Tables 4-5)

| Variant | Detected BCBs | Total Covered Lines | Live Valid Startup Rate |
|---|---:|---:|---:|
| `BCFuzzer^-_noCfg` (without MIM & Two-Stage MEI) | 4 / 20 | 166,787 | 60.5% (5,844 / 9,656) |
| `BCFuzzer^-_noSched` (without Two-Level Scheduler) | 4 / 20 | 133,020 | 94.1% |
| **Full BCFuzzer** | **20 / 20** | **202,550** | **94.3% (4,271 / 4,529)** |

---

## Quickstart

### 1. Local Verification (No Blockchain Binaries Required)

```bash
pip3 install -r requirements.txt

# Run core unit tests (MIM, Mutator, Two-Stage MEI, Two-Level Scheduler, BCB Oracle)
python3 -m unittest discover -s bcfuzzer/tests -v

# Inspect all 4 platform schemas, deployment scopes, and interaction corpora
python3 bcfuzzer/cli.py list --target all

# Regenerate Tables 2-5 and Figures 8 & 11 directly from archived results/
python3 scripts/regenerate_tables_and_figures.py --out-dir generated
```

### 2. Docker Verification

```bash
docker build -t bcfuzzer-artifact .
docker run --rm bcfuzzer-artifact
```

### 3. Live Fuzzing and Reproduction on Unmodified Binaries

See [docs/ENVIRONMENT.md](docs/ENVIRONMENT.md) for pinned upstream commits and build instructions, and [docs/ARTIFACT.md](docs/ARTIFACT.md) for step-by-step RQ1-RQ4 live execution commands.
