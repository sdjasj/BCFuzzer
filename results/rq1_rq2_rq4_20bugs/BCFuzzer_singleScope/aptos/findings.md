# BCFuzzer Discovered BCBs Report

Total unique findings: **2**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-APTOS-001-a6940b` | aptos | `aptos_validators` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (rust_panic: panicked at /home/user/.cargo/registry/src/index.crates.io-1949cf) | `aptos_qs_batch_request_load` |
| 2 | `BCB-APTOS-002-47bad6` | aptos | `aptos_validators` | `D6` | ProgressFailure | **medium** | Cross-node RPC saturation / redundant verification amplification | `aptos_qs_batch_request_load` |
