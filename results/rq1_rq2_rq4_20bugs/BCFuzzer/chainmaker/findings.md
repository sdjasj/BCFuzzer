# BCFuzzer Discovered BCBs Report

Total unique findings: **6**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-CHAINMAKER-001-d4b4c5` | chainmaker | `cm_tbft` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (go_panic: panic: proto: wrong wireType = 0 for field Msg) | `cm_nonval_idle_observe` |
| 2 | `BCB-CHAINMAKER-002-6f8942` | chainmaker | `cm_tbft` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (go_panic: panic: proto: wrong wireType = 0 for field Msg) | `cm_nonval_idle_observe` |
| 3 | `BCB-CHAINMAKER-003-535b41` | chainmaker | `cm_raft` | `D4` | ProgressFailure | **critical** | 9/10 honest validators permanently deadlocked by multi-chain RWSet mismatch | `cm_multichain_large_tx` |
| 4 | `BCB-CHAINMAKER-004-d6dc66` | chainmaker | `cm_tbft` | `D4` | ProgressFailure | **high** | Honest joiner permanently blocked in ListenSyncToIdealHeight by forged high chain | `cm_joiner_sync_stall` |
| 5 | `BCB-CHAINMAKER-005-2739e2` | chainmaker | `cm_dpos` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (go_panic: panic: runtime error: invalid memory address or nil pointer dereferenc) | `cm_dpos_startup_idle` |
| 6 | `BCB-CHAINMAKER-006-ee1694` | chainmaker | `cm_raft` | `D6` | ProgressFailure | **high** | Honest Raft leader forced to step down (term inflation/churn) | `cm_nonval_raft_churn` |
