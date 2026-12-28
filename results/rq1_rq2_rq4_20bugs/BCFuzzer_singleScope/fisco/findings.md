# BCFuzzer Discovered BCBs Report

Total unique findings: **4**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-FISCO-001-cc728a` | fisco | `fisco_pbft_evm` | `D2` | PeerFailure | **critical** | Remote/cross-node OOM kill on honest peer | `fisco_rotating_reconnect_oom` |
| 2 | `BCB-FISCO-002-62fda2` | fisco | `fisco_pbft_evm` | `D7` | TransactionFailure | **critical** | Expired historical transaction replayed across all honest nodes | `fisco_expired_tx_replay` |
| 3 | `BCB-FISCO-003-cd046c` | fisco | `fisco_pbft_ext` | `D3` | PeerFailure | **critical** | Untrusted external peer penetrated honest mTLS routing tables | `fisco_external_selfsigned_join` |
| 4 | `BCB-FISCO-004-2a2a90` | fisco | `fisco_pbft_evm` | `D4` | ProgressFailure | **critical** | All 9 honest validators permanently frozen at height 2 after killing node0 | `fisco_advance_and_kill_mutant` |
