# BCFuzzer Discovered BCBs Report

Total unique findings: **4**

| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |
|---:|---|---|---|---|---|---|---|---|
| 1 | `BCB-GETH-001-3b426a` | geth | `geth_discv5` | `D3` | PeerFailure | **critical** | Unverified outbound network dial/probe to advertised IP | `geth_discv_peering` |
| 2 | `BCB-GETH-002-f7239e` | geth | `geth_discv4` | `D3` | PeerFailure | **critical** | Unverified outbound network dial/probe to advertised IP | `geth_discv_peering` |
| 3 | `BCB-GETH-003-a1d739` | geth | `geth_pos_engine` | `D3` | PeerFailure | **high** | NAT port-mapping ENR corruption (unmapped enr.QUIC / overwritten enr.UDP) | `geth_nat_quic_enr` |
| 4 | `BCB-GETH-004-45e736` | geth | `geth_pos_engine` | `D2` | PeerFailure | **high** | Permanent in-memory fetcher state leak after partial cell delivery | `geth_eth72_blob_partial_delivery` |
