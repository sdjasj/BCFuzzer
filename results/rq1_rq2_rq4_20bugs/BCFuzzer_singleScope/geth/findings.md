# BCFuzzer Discovered BCBs Report

Total unique findings: **2**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-GETH-001-a1d739` | geth | `geth_pos_engine` | `D3` | PeerFailure | **high** | NAT port-mapping ENR corruption (unmapped enr.QUIC / overwritten enr.UDP) | `geth_nat_quic_enr` |
| 2 | `BCB-GETH-002-45e736` | geth | `geth_pos_engine` | `D2` | PeerFailure | **high** | Permanent in-memory fetcher state leak after partial cell delivery | `geth_eth72_blob_partial_delivery` |
