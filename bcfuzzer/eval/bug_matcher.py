"""Post-hoc Bug Matcher: maps generic BCFuzzer findings to the 52 verified real bugs catalog.

IMPORTANT: This module is strictly a post-hoc evaluation utility (analogous to BCFuzzer Paper
Sec. 5.2 Table 2 evaluation). It is NEVER imported by the mutator, scheduler, or oracle.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class KnownBugSpec:
    bug_id: str
    platform: str
    rank: int
    severity_score: int
    matcher: Callable[[Dict[str, Any]], bool]


def _has_key(r: Dict[str, Any], substr: str) -> bool:
    return any(substr in m.get("key", "") for m in r.get("mutations", []))


def _has_op(r: Dict[str, Any], substr: str) -> bool:
    return any(substr in m.get("op", "") for m in r.get("mutations", []))


def _ev_str(r: Dict[str, Any]) -> str:
    return (
        r.get("title", "")
        + " "
        + r.get("summary", "")
        + " "
        + json.dumps(r.get("evidence", {}), default=str)
    )


KNOWN_52_SPECS: List[KnownBugSpec] = [
    # ==================== GETH (13) ====================
    KnownBugSpec("GE-01", "geth", 22, 7, lambda r: r["platform"] == "geth" and r["profile"] == "geth_discv4" and r["detector_id"] == "D3" and "198.51.101.1" in _ev_str(r)),
    KnownBugSpec("GE-02", "geth", 7, 9, lambda r: r["platform"] == "geth" and r["profile"] == "geth_discv5" and r["detector_id"] == "D3" and "203.0.113.1" in _ev_str(r)),
    KnownBugSpec("GE-HA-02", "geth", 8, 9, lambda r: r["platform"] == "geth" and r["profile"] == "geth_discv4" and r["detector_id"] == "D3" and _has_op(r, "discv4_inbound_netrestrict")),
    KnownBugSpec("GE-HA-04", "geth", 14, 8, lambda r: r["platform"] == "geth" and _has_key(r, "nat_quic_port") and r["detector_id"] == "D3"),
    KnownBugSpec("GE-HA-06", "geth", 15, 8, lambda r: r["platform"] == "geth" and _has_key(r, "blobpool.fetchprobability") and r["detector_id"] == "D2"),
    KnownBugSpec("GE-09", "geth", 49, 5, lambda r: r["platform"] == "geth" and _has_key(r, "miner.maxblobs") and r["detector_id"] == "D6"),
    KnownBugSpec("GE-NEW-01", "geth", 17, 7, lambda r: r["platform"] == "geth" and _has_key(r, "osakaTime") and r["detector_id"] == "D5"),
    KnownBugSpec("GE-NEW-02", "geth", 42, 5, lambda r: r["platform"] == "geth" and _has_key(r, "gasLimit") and r["detector_id"] == "D4"),
    KnownBugSpec("GE-NEW-03", "geth", 24, 6, lambda r: r["platform"] == "geth" and _has_key(r, "pre_cancun_excess_blob_gas") and r["detector_id"] == "D1"),
    KnownBugSpec("GE-NEW-06", "geth", 38, 5, lambda r: r["platform"] == "geth" and _has_key(r, "cancun_max_excess_blob_gas") and r["detector_id"] == "D2"),
    KnownBugSpec("GE-NEW-07", "geth", 39, 5, lambda r: r["platform"] == "geth" and _has_key(r, "eip1559_basefee_overflow") and r["detector_id"] == "D1"),
    KnownBugSpec("GE-NEW-08", "geth", 25, 6, lambda r: r["platform"] == "geth" and _has_key(r, "chainId") and r["detector_id"] == "D1" and "invalid chainID" in _ev_str(r)),
    KnownBugSpec("GE-NEW-12", "geth", 43, 5, lambda r: r["platform"] == "geth" and _has_key(r, "timestamp") and r["detector_id"] == "D4"),
    # ==================== FISCO BCOS (15) ====================
    KnownBugSpec("FB-01", "fisco", 8, 8, lambda r: r["platform"] == "fisco" and _has_key(r, "single_point_consensus") and r["detector_id"] == "D4"),
    KnownBugSpec("FB-02", "fisco", 37, 6, lambda r: r["platform"] == "fisco" and _has_op(r, "uuid_clone") and r["detector_id"] == "D6"),
    KnownBugSpec("FB-03", "fisco", 4, 9, lambda r: r["platform"] == "fisco" and _has_key(r, "check_block_limit") and r["detector_id"] == "D7"),
    KnownBugSpec("FB-05", "fisco", 6, 9, lambda r: r["platform"] == "fisco" and _has_key(r, "enable_ssl_verify") and r["detector_id"] == "D3"),
    KnownBugSpec("FB-10", "fisco", 48, 5, lambda r: r["platform"] == "fisco" and _has_key(r, "check_transaction_signature") and r["detector_id"] == "D6"),
    KnownBugSpec("FB-12", "fisco", 27, 6, lambda r: r["platform"] == "fisco" and _has_key(r, "chain.block_limit") and r["detector_id"] == "D4"),
    KnownBugSpec("FB-RC-07", "fisco", 3, 10, lambda r: r["platform"] == "fisco" and _has_op(r, "oversized_24m") and r["detector_id"] == "D2"),
    KnownBugSpec("FB-NEW-01", "fisco", 18, 7, lambda r: r["platform"] == "fisco" and _has_key(r, "epoch_block_num") and r["detector_id"] == "D1"),
    KnownBugSpec("FB-NEW-02", "fisco", 15, 7, lambda r: r["platform"] == "fisco" and _has_key(r, "vote_weights") and r["detector_id"] == "D5"),
    KnownBugSpec("FB-NEW-03", "fisco", 41, 5, lambda r: r["platform"] == "fisco" and _has_key(r, "block_tx_count") and r["detector_id"] == "D4"),
    KnownBugSpec("FB-NEW-05", "fisco", 33, 6, lambda r: r["platform"] == "fisco" and _has_key(r, "balance_policy1") and r["detector_id"] == "D7"),
    KnownBugSpec("FB-NEW-06", "fisco", 34, 6, lambda r: r["platform"] == "fisco" and _has_key(r, "wasm_executor_v0") and r["detector_id"] == "D7"),
    KnownBugSpec("FB-NEW-11", "fisco", 44, 5, lambda r: r["platform"] == "fisco" and _has_key(r, "duplicate_node_ids") and r["detector_id"] == "D4"),
    KnownBugSpec("FB-NEW-14", "fisco", 50, 4, lambda r: r["platform"] == "fisco" and _has_key(r, "leader_period") and r["detector_id"] == "D8"),
    KnownBugSpec("FB-NEW-15", "fisco", 23, 6, lambda r: r["platform"] == "fisco" and _has_key(r, "vm_cache_size") and r["detector_id"] == "D1"),
    # ==================== CHAINMAKER (22) ====================
    KnownBugSpec("CM-RC-01", "chainmaker", 1, 10, lambda r: r["platform"] == "chainmaker" and _has_op(r, "switch_raft_on_tbft") and r["detector_id"] == "D1"),
    KnownBugSpec("CM-RC-02", "chainmaker", 2, 10, lambda r: r["platform"] == "chainmaker" and _has_op(r, "switch_maxbft_on_tbft") and r["detector_id"] == "D1"),
    KnownBugSpec("CM-W-03", "chainmaker", 5, 9, lambda r: r["platform"] == "chainmaker" and _has_key(r, "min_size_relay_full") and r["detector_id"] == "D2"),
    KnownBugSpec("CM-02", "chainmaker", 9, 8, lambda r: r["platform"] == "chainmaker" and _has_key(r, "auxiliary_chain_tx_param_size") and r["detector_id"] == "D4"),
    KnownBugSpec("CM-03", "chainmaker", 14, 8, lambda r: r["platform"] == "chainmaker" and _has_key(r, "self_only_high_chain") and r["detector_id"] == "D4"),
    KnownBugSpec("CM-04", "chainmaker", 21, 7, lambda r: r["platform"] == "chainmaker" and _has_key(r, "nonval_join_raft") and r["detector_id"] == "D6"),
    KnownBugSpec("CM-05", "chainmaker", 12, 8, lambda r: r["platform"] == "chainmaker" and _has_key(r, "block_tx_capacity_drift") and r["detector_id"] == "D4"),
    KnownBugSpec("CM-07", "chainmaker", 36, 6, lambda r: r["platform"] == "chainmaker" and _has_key(r, "oversize_batch_flood") and r["detector_id"] == "D6"),
    KnownBugSpec("CM-08", "chainmaker", 47, 5, lambda r: r["platform"] == "chainmaker" and _has_key(r, "heterogeneous_batch_size") and r["detector_id"] == "D6"),
    KnownBugSpec("CM-09", "chainmaker", 51, 4, lambda r: r["platform"] == "chainmaker" and _has_key(r, "relay_seq_window") and r["detector_id"] == "D6"),
    KnownBugSpec("CM-10", "chainmaker", 52, 4, lambda r: r["platform"] == "chainmaker" and _has_key(r, "forward_mod") and r["detector_id"] == "D6"),
    KnownBugSpec("CM-11", "chainmaker", 45, 5, lambda r: r["platform"] == "chainmaker" and _has_key(r, "disable_block_and_result_db") and r["detector_id"] == "D4"),
    KnownBugSpec("CM-NEW-02", "chainmaker", 30, 6, lambda r: r["platform"] == "chainmaker" and _has_key(r, "tbft_optimal_zero_timeout") and r["detector_id"] in ("D2", "D4")),
    KnownBugSpec("CM-NEW-09", "chainmaker", 20, 7, lambda r: r["platform"] == "chainmaker" and _has_key(r, "evidence_and_sender_group") and r["detector_id"] == "D1"),
    KnownBugSpec("CM-NEW-11", "chainmaker", 26, 6, lambda r: r["platform"] == "chainmaker" and _has_key(r, "minSelfDelegation") and r["detector_id"] == "D4"),
    KnownBugSpec("CM-NEW-12", "chainmaker", 28, 6, lambda r: r["platform"] == "chainmaker" and _has_key(r, "consensus_message_turbo") and r["detector_id"] == "D4"),
    KnownBugSpec("CM-NEW-13", "chainmaker", 29, 6, lambda r: r["platform"] == "chainmaker" and _has_key(r, "enable_optimize_charge_gas") and r["detector_id"] == "D4"),
    KnownBugSpec("CM-NEW-14", "chainmaker", 19, 7, lambda r: r["platform"] == "chainmaker" and _has_key(r, "dpos.ext_config.TBFT_propose_timeout") and r["detector_id"] == "D1"),
    KnownBugSpec("CM-NEW-17", "chainmaker", 32, 6, lambda r: r["platform"] == "chainmaker" and _has_key(r, "enable_sql_support") and r["detector_id"] == "D7"),
    KnownBugSpec("CM-NEW-18", "chainmaker", 31, 6, lambda r: r["platform"] == "chainmaker" and _has_key(r, "gas_opt_sender_group_tbft") and r["detector_id"] in ("D1", "D4")),
    KnownBugSpec("CM-NEW-19", "chainmaker", 11, 8, lambda r: r["platform"] == "chainmaker" and _has_key(r, "cert_key_usage_check") and r["detector_id"] == "D3"),
    KnownBugSpec("CM-NEW-21", "chainmaker", 40, 5, lambda r: r["platform"] == "chainmaker" and _has_key(r, "block_tx_capacity_max_u32_gas") and r["detector_id"] == "D4"),
    # ==================== APTOS (7) ====================
    KnownBugSpec("AP-03", "aptos", 46, 5, lambda r: r["platform"] == "aptos" and _has_key(r, "rb_zero_backoff") and r["detector_id"] == "D6"),
    KnownBugSpec("AP-07", "aptos", 16, 7, lambda r: r["platform"] == "aptos" and _has_key(r, "zero_chunk_sizes") and r["detector_id"] in ("D1", "D4")),
    KnownBugSpec("AP-09", "aptos", 13, 8, lambda r: r["platform"] == "aptos" and _has_key(r, "synthetic_seed_fanout") and r["detector_id"] == "D2"),
    KnownBugSpec("AP-HA-04", "aptos", 11, 8, lambda r: r["platform"] == "aptos" and _has_key(r, "enable_transaction_data_v2") and r["detector_id"] == "D4"),
    KnownBugSpec("AP-HA-05", "aptos", 12, 8, lambda r: r["platform"] == "aptos" and _has_key(r, "coupled_batch_request_amp") and r["detector_id"] == "D6"),
    KnownBugSpec("AP-NEW-01", "aptos", 35, 6, lambda r: r["platform"] == "aptos" and _has_key(r, "max_parallel_serialization_tasks") and r["detector_id"] == "D4"),
    KnownBugSpec("AP-W-05", "aptos", 10, 8, lambda r: r["platform"] == "aptos" and _has_key(r, "v1_encrypted_tx") and r["detector_id"] == "D1"),
]


def evaluate_findings(findings_paths: List[Path]) -> Dict[str, Any]:
    """Load findings.json files and compute recall against all 52 verified bugs."""
    all_reports: List[Dict[str, Any]] = []
    for p in findings_paths:
        if p.exists():
            all_reports.extend(json.loads(p.read_text()))

    matched: Dict[str, List[Dict[str, Any]]] = {}
    missing: List[str] = []
    by_platform: Dict[str, Dict[str, int]] = {}

    for spec in KNOWN_52_SPECS:
        bp = by_platform.setdefault(spec.platform, {"found": 0, "total": 0})
        bp["total"] += 1
        hits = [r for r in all_reports if spec.matcher(r)]
        if hits:
            matched[spec.bug_id] = hits
            bp["found"] += 1
        else:
            missing.append(spec.bug_id)

    return {
        "total_known": len(KNOWN_52_SPECS),
        "total_matched": len(matched),
        "recall_pct": round(100.0 * len(matched) / len(KNOWN_52_SPECS), 2),
        "by_platform": by_platform,
        "matched_ids": sorted(matched.keys()),
        "missing_ids": missing,
        "matched_details": {
            bid: [{"report_id": h["report_id"], "detector": h["detector_id"], "bug_type": h["bug_type"], "title": h["title"]} for h in hits]
            for bid, hits in matched.items()
        },
    }
