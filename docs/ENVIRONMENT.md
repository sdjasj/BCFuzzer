# Target Environment & Build Instructions

BCFuzzer evaluates unmodified upstream binaries for bug discovery and startup admission, and source-instrumented builds for equal-budget 2-hour live-node line coverage. All experiments run strictly on isolated local clusters without public mainnet access.

## Pinned Target Versions

| Platform | Language | Version / Commit | Config Carriers | Coverage Instrumentation |
|---|---|---|---|---|
| **ChainMaker** | Go | `v2.3.10` (`140a76e`) | `chainmaker.yml`, `bc1.yml`, `bc2.yml` | Go 1.24 `-cover` (`GOCOVERDIR`, 321 pkgs) |
| **FISCO BCOS** | C++ | `v3.17.1` (`58920ae`) | `config.ini`, `config.genesis`, `nodes.json` | GCC `--coverage` (`gcov` / `lcov`) |
| **Go-Ethereum** | Go | `v1.17.11-unstable` (`cf1cfbf`) | CLI flags, `genesis.json`, TOML | Go 1.25 `-cover` (`GOCOVERDIR`) |
| **Aptos** | Rust | `main @134ece4e` | `node.yaml`, `genesis.blob`, `waypoint.txt` | Rust `-C instrument-coverage` (`llvm-cov`) |

## Host Requirements

- **OS**: Ubuntu 22.04 LTS x86_64
- **Python**: 3.10+ (`pip3 install -r requirements.txt`)
- **System isolation**: `taskset` (CPU pinning) and `systemd-run --user --scope` (cgroups for deterministic host-safe OOM testing)
- **Toolchains** (required only for building target binaries and native workload helpers from source):
  - Go 1.24 / 1.25
  - GCC / G++ 11+ and CMake 3.22+ (`lcov` for C++ coverage)
  - Rust toolchain with `llvm-tools-preview` (`llvm-profdata`, `llvm-cov`)
  - OpenSSL (for self-signed certificate tests on FISCO BCOS)

## Environment Variables for Binary Paths

All platform adapters resolve binary and template paths through environment variables (with defaults under `$BCFUZZER_WORKSPACE`, defaulting to `/workspace`):

| Variable | Description |
|---|---|
| `BCFUZZER_WORKSPACE` | Base workspace containing target checkouts |
| `BCFUZZER_CHAINMAKER_BIN` | Path to unmodified `chainmaker` binary |
| `BCFUZZER_CMC_BIN` | Path to ChainMaker `cmc` CLI binary |
| `BCFUZZER_FISCO_BIN` | Path to unmodified `fisco-bcos` binary |
| `BCFUZZER_BUILD_CHAIN_SH` | Path to FISCO BCOS `build_chain.sh` |
| `BCFUZZER_GETH_ETH72_BIN` | Path to compiled `bcfuzzer/tools/bcfuzzer_geth_eth72.go` helper |
| `BCFUZZER_APTOS_BIN` | Path to unmodified `aptos-node` binary |
| `BCFUZZER_APTOS_TX_BIN` | Path to compiled `bcfuzzer/tools/bcfuzzer_aptos_tx.rs` helper |
| `BCFUZZER_APTOS_LOADGEN_BIN` | Path to compiled `bcfuzzer/tools/bcfuzzer_aptos_loadgen.rs` helper |

## Building Native Workload Helpers

The native workload helper source files live under `bcfuzzer/tools/`:
- `bcfuzzer/tools/bcfuzzer_geth_eth72.go`: RLPx `ETH/72` peer driver for Go-Ethereum `BlobFetcher` testing.
- `bcfuzzer/tools/bcfuzzer_aptos_tx.rs`: Transaction submission helper for Aptos (including ChunkyDKG encrypted transactions).
- `bcfuzzer/tools/bcfuzzer_aptos_loadgen.rs`: Concurrent load driver for Aptos Quorum Store testing.
