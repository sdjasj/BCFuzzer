# Catalog of 20 Confirmed and Fixed Cross-Node BCBs (Table 1)

This catalog maps each of the 20 previously unknown cross-node Blockchain Configuration Bugs (BCBs) reported in Table 1 of the paper (**18 Fixed, 2 Confirmed**) to its deployment scope, Oracle dimension, and archived evidence bundle under `results/rq1_rq2_rq4_20bugs/BCFuzzer/`.

| # | Platform | Deployment Scope | Failure Class | Summary | Status | Archived Evidence Directory |
|---:|---|---|---|---|---|---|
| 1 | ChainMaker | Non-validator | Peer Failure | Non-validator `consensus.type=4` sends Raft `MsgVote`, panicking 10 TBFT peers. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/chainmaker/evidence/BCB-CHAINMAKER-001-d4b4c5` |
| 2 | ChainMaker | Non-validator | Peer Failure | Non-validator `consensus.type=3` sends MaxBFT status, crashing 10 TBFT peers. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/chainmaker/evidence/BCB-CHAINMAKER-002-6f8942` |
| 3 | ChainMaker | Single validator | Progress Failure | Chain2 `tx_parameter_size=1` reload overwrites global limit, deadlocking 9 peers. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/chainmaker/evidence/BCB-CHAINMAKER-003-535b41` |
| 4 | ChainMaker | Non-validator | Progress Failure | Non-validator forging an isolated high chain stalls fresh honest sync joiners. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/chainmaker/evidence/BCB-CHAINMAKER-004-d6dc66` |
| 5 | ChainMaker | Shared genesis | Peer Failure | Missing DPoS verifier lets malformed `TBFT_propose_timeout` SIGSEGV 4 nodes. | Confirmed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/chainmaker/evidence/BCB-CHAINMAKER-005-2739e2` |
| 6 | ChainMaker | Non-validator | Progress Failure | Non-validator high-term Raft `MsgVote` induces continuous honest leader churn. | Confirmed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/chainmaker/evidence/BCB-CHAINMAKER-006-ee1694` |
| 7 | FISCO BCOS | Single validator | Peer Failure | Unbounded 24 MiB `p2p.uuid` with unevicted cache causes remote OOM on peers. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/fisco/evidence/BCB-FISCO-001-cc728a` |
| 8 | FISCO BCOS | Single validator | Transaction Failure | `check_block_limit=false` lets a leader replay an expired Block-2 tx on 10 peers. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/fisco/evidence/BCB-FISCO-002-62fda2` |
| 9 | FISCO BCOS | Single validator | Peer Failure | `enable_ssl_verify=false` leaks a self-signed peer into honest mTLS tables. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/fisco/evidence/BCB-FISCO-003-cd046c` |
| 10 | FISCO BCOS | Single validator | Progress Failure | `single_point_consensus=true` raises watermark, freezing 9 honest peers on exit. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/fisco/evidence/BCB-FISCO-004-2a2a90` |
| 11 | FISCO BCOS | Shared genesis | Progress Failure | PBFT `voteWeight` uint64 overflow yields `quorum=1`, letting 1 solo node commit. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/fisco/evidence/BCB-FISCO-005-82d951` |
| 12 | FISCO BCOS | Shared genesis | Peer Failure | Shared rotated PBFT (rPBFT) genesis `epoch_block_num=0` SIGFPEs 4 nodes. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/fisco/evidence/BCB-FISCO-006-893504` |
| 13 | Go-Ethereum | External peer | Peer Failure | External discv5 `--nat extip` bypasses `CheckRelayAddr` and honest `--netrestrict`. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/geth/evidence/BCB-GETH-001-3b426a` |
| 14 | Go-Ethereum | External peer | Peer Failure | External discv4 inbound `PING` bypasses honest `--netrestrict` and low-port checks. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/geth/evidence/BCB-GETH-002-f7239e` |
| 15 | Go-Ethereum | Single validator | Peer Failure | NAT mapping with `--quic.port` leaves `enr.QUIC` unmapped and overwrites `enr.UDP`. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/geth/evidence/BCB-GETH-003-a1d739` |
| 16 | Go-Ethereum | Single validator | Peer Failure | `BlobFetcher` cleanup under `fetchprobability` leaks fetches on partial delivery. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/geth/evidence/BCB-GETH-004-45e736` |
| 17 | Aptos | Upstream majority | Progress Failure | Upstream majority `max_*_chunk_size=0` stalls default VFN at v0 until panic. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/aptos/evidence/BCB-APTOS-001-3fcc3a` |
| 18 | Aptos | External peer | Peer Failure | External PFN binding 200 PeerIds to 1 Noise key floods VFN over 60k TCP conns. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/aptos/evidence/BCB-APTOS-003-17b73b` |
| 19 | Aptos | Upstream majority | Progress Failure | Upstream `enable_transaction_data_v2=false` drops V2 requests, stalling VFN. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/aptos/evidence/BCB-APTOS-004-421a6b` |
| 20 | Aptos | Single validator | Progress Failure | Validator `batch_request_num_peers=100000` amplifies `BatchRequest` RPCs. | Fixed | `results/rq1_rq2_rq4_20bugs/BCFuzzer/aptos/evidence/BCB-APTOS-005-47bad6` |
