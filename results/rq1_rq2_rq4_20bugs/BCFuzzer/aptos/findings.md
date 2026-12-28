# BCFuzzer Discovered BCBs Report

Total unique findings: **5**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-APTOS-001-3fcc3a` | aptos | `aptos_val_vfn` | `D1` | PeerFailure | **critical** | Uncaught node crash/panic (rust_panic: panicked at state-sync/aptos-data-client/src/latency_monitor.rs:329:) | `aptos_vfn_storage_sync` |
| 2 | `BCB-APTOS-002-6c276f` | aptos | `aptos_val_vfn` | `D4` | ProgressFailure | **high** | Honest VFN permanently stalled at version 0 (zero OptimalChunkSizes) & watchdog panic | `aptos_vfn_storage_sync` |
| 3 | `BCB-APTOS-003-17b73b` | aptos | `aptos_val_vfn_pfn` | `D2` | PeerFailure | **critical** | Cross-node resource/connection/log exhaustion storm | `aptos_pfn_inbound_storm` |
| 4 | `BCB-APTOS-004-421a6b` | aptos | `aptos_val_vfn` | `D4` | ProgressFailure | **high** | Honest VFN permanently stalled at version 0 (upstream enable_transaction_data_v2=false silent drop) | `aptos_vfn_storage_sync_v2` |
| 5 | `BCB-APTOS-005-47bad6` | aptos | `aptos_validators` | `D6` | ProgressFailure | **medium** | Cross-node RPC saturation / redundant verification amplification | `aptos_qs_batch_request_load` |
