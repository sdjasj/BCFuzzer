# BCFuzzer Discovered BCBs Report

Total unique findings: **3**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-CHAINMAKER-001-d4b4c5` | chainmaker | `cm_tbft` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (go_panic: panic: proto: wrong wireType = 0 for field Msg) | `cm_nonval_idle_observe` |
| 2 | `BCB-CHAINMAKER-002-6f8942` | chainmaker | `cm_tbft` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (go_panic: panic: proto: wrong wireType = 0 for field Msg) | `cm_nonval_idle_observe` |
| 3 | `BCB-CHAINMAKER-003-2739e2` | chainmaker | `cm_dpos` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (go_panic: panic: runtime error: invalid memory address or nil pointer dereferenc) | `cm_dpos_startup_idle` |
