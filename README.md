# BCFuzzer

**BCFuzzer** is a general framework for detecting cross-node **Blockchain Configuration Bugs (BCBs)** through multi-scope configuration and workload interaction fuzzing.

## Architecture

BCFuzzer comprises three main parts:
1. **Configuration Generator** (`bcfuzzer/core/models.py`, `bcfuzzer/core/mutator.py`, `bcfuzzer/core/mei.py`):
   - *Mutable Items Model (MIM)*: declares typed configuration items, coupled option pairs, config carriers, and eligible deployment scopes.
   - *Type-Aware Mutator*: applies category-specific mutation rules, boundaries, and key omissions across six deployment scopes.
   - *Two-Stage Admission (MEI)*: probes startup and peer-join outcomes to separate consistent from inconsistent options while forwarding post-parse startup crashes and CPU hangs directly to the Oracle.
2. **Two-Level Scheduler** (`bcfuzzer/core/scheduler.py`, `bcfuzzer/core/engine.py`):
   - *Multi-Scope Placement Pool*: maintains admitted multi-scope placements.
   - *Worker Allocation Policy*: balances exploration and fuzzing workers using unexplored-item probability $P_{\text{unexplored}}(i) = 1/(|V_i| + 1)$.
   - *Affinity Seed Selector*: pairs each admitted placement with category-matched, least-tested distributed workloads from $\mathcal{D} = \mathcal{T} \cup \mathcal{M} \cup \mathcal{L}$.
3. **Interaction Adaptor & BCB Oracle** (`bcfuzzer/adapters/`, `bcfuzzer/schemas/`, `bcfuzzer/oracle/`, `bcfuzzer/tools/`):
   - Narrow platform adapters, typed configuration schemas, interaction corpora, process/cgroup isolation utilities, and a three-dimensional cross-node **BCB Oracle** (*Peer Failures*, *Progress Failures*, and *Transaction Failures*) for **Go-Ethereum**, **FISCO BCOS**, **ChainMaker**, and **Aptos**.

---

## Repository Structure

```text
BCFuzzer/
├── README.md                     # Tool overview and quickstart
├── Dockerfile                    # Reproducible Ubuntu 22.04 container
├── requirements.txt              # Python dependencies
├── LICENSE                       # MIT License
├── docs/
│   └── ENVIRONMENT.md            # Pinned target versions, build toolchains, and env vars
└── bcfuzzer/
    ├── cli.py                    # CLI entrypoint (run | list)
    ├── core/                     # MIM, Type-Aware Mutator, Two-Stage MEI, Two-Level Scheduler, engine, isolation utils
    ├── adapters/                 # Narrow adapters for Go-Ethereum, FISCO BCOS, ChainMaker, and Aptos
    ├── schemas/                  # Typed configuration schemas & interaction corpora (T, M, L)
    ├── oracle/                   # Multi-Dimensional BCB Oracle & telemetry reporter
    ├── tools/                    # Native Go & Rust workload helpers (ETH/72 blob peer, Aptos tx & loadgen)
    └── tests/                    # Unit tests for MIM, Mutator, MEI, Scheduler, Oracle, and BugReporter
```

---

## Quickstart

### 1. Local Sanity Checks (No Blockchain Binaries Required)

```bash
pip3 install -r requirements.txt

# Run unit tests for core components (MIM, Mutator, Two-Stage MEI, Scheduler, Oracle)
python3 -m unittest discover -s bcfuzzer/tests -v

# Inspect platform deployment profiles, typed configuration schemas, and interaction corpora
python3 bcfuzzer/cli.py list --target all
```

### 2. Docker Verification

```bash
docker build -t bcfuzzer .
docker run --rm bcfuzzer
```

### 3. Running Live Fuzzing Campaigns

Configure target binary paths and toolchains per [docs/ENVIRONMENT.md](docs/ENVIRONMENT.md), then launch isolated local fuzzing runs:

```bash
# Run multi-scope configuration-workload fuzzing on a target (geth | fisco | chainmaker | aptos | all)
python3 bcfuzzer/cli.py run --target geth --strategy fuzz --workers 2 --timeout 3600

# Run systematic coverage across all modeled items and interaction seeds
python3 bcfuzzer/cli.py run --target fisco --strategy systematic --workers 2

# Ablation options supported directly by the CLI
python3 bcfuzzer/cli.py run --target chainmaker --no-config-gen --timeout 3600
python3 bcfuzzer/cli.py run --target aptos --single-scope --timeout 3600
```

## Adapting BCFuzzer to a New Blockchain Platform

Porting BCFuzzer requires implementing only three hooks on `PlatformAdapter` (`bcfuzzer/adapters/base.py`):
1. `get_config_schema()` — declare typed configuration items, carriers, and eligible scopes.
2. `get_interaction_corpus()` — supply parameterized transaction, protocol-message, and peer-lifecycle seeds.
3. `execute_test()` — serialize multi-scope placements, launch isolated clusters, and return structured `ExecutionObservation` telemetry.
