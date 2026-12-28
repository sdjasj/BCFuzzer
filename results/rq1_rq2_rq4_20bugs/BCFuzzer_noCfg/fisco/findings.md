# BCFuzzer Discovered BCBs Report

Total unique findings: **3**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-FISCO-001-62fda2` | fisco | `fisco_pbft_evm` | `D7` | TransactionFailure | **critical** | Expired historical transaction replayed across all honest nodes | `fisco_expired_tx_replay` |
| 2 | `BCB-FISCO-002-cd046c` | fisco | `fisco_pbft_ext` | `D3` | PeerFailure | **critical** | Untrusted external peer penetrated honest mTLS routing tables | `fisco_external_selfsigned_join` |
| 3 | `BCB-FISCO-003-2a2a90` | fisco | `fisco_pbft_evm` | `D4` | ProgressFailure | **critical** | All 9 honest validators permanently frozen at height 4 after killing node0 | `fisco_advance_and_kill_mutant` |
