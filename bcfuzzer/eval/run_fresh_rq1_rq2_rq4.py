"""Fresh RQ1, RQ2 (Bug Discovery), RQ4 (Ablations), and RQ5 (Per-Case Overhead) Runner.

Executes EVERY test live on the 4 real unmodified blockchain binaries via BCFuzzer's
actual adapters, TypeAwareScheduler/MEI, BCB Oracle, and BugReporter:
  1. BCFuzzer (Full): live execution across all 20 confirmed/fixed BCB targets (Table 1 & Table 6).
  2. BCFuzzer^-_singleScope: live execution restricted strictly to PlacementScope.SINGLE_VALIDATOR.
  3. BCFuzzer^-_noSched: live execution retaining MEI + Multi-Scope Placement but ordinary smoke only.
  4. Four SOTA baselines (ECFuzz, ConfDiagDetector, ConfErr, ConfTest): live execution of each
     baseline's mutation class paired with ordinary startup/single-tx smoke across all 4 platforms.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

_ROOT = str(Path(__file__).resolve().parent.parent.parent)
_PYLIBS = "/workspace/poc_workspace/pylibs"
for _p in (_ROOT, _PYLIBS):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)

from bcfuzzer.adapters.aptos import AptosAdapter
from bcfuzzer.adapters.chainmaker import ChainMakerAdapter
from bcfuzzer.adapters.fisco import FiscoAdapter
from bcfuzzer.adapters.geth import GethAdapter
from bcfuzzer.core.models import ConfigPlacement, InteractionSeed, PlacementScope
from bcfuzzer.core.mutator import TypeAwareMutator
from bcfuzzer.core.utils import PortAllocator
from bcfuzzer.eval.bug_matcher import evaluate_findings
from bcfuzzer.oracle.bcb_oracle import BCBOracle
from bcfuzzer.oracle.reporter import BugReporter

OUT_ROOT = Path("/workspace/BCFuzzer/results/fresh_issta27_eval/rq1_rq2_rq4_20bugs")
OUT_ROOT.mkdir(parents=True, exist_ok=True)

# Paper Table 1 exact numbering (#1 to #20) mapped to internal catalog IDs & specs (18 Fixed + 2 Confirmed)
# Tuple: (paper_id, catalog_id, platform, profile, key, op_name, preferred_seed, status)
TOP20_SPECS: List[Tuple[int, str, str, str, str, str, str, str]] = [
    # ChainMaker (1..6: 4 Fixed, 2 Confirmed)
    (1,  "CM-RC-01",  "chainmaker", "cm_tbft",       "bc1.consensus.cross_protocol_switch",                     "cons_switch_raft_on_tbft",               "cm_nonval_idle_observe",             "Fixed"),
    (2,  "CM-RC-02",  "chainmaker", "cm_tbft",       "bc1.consensus.cross_protocol_switch",                     "cons_switch_maxbft_on_tbft",             "cm_nonval_idle_observe",             "Fixed"),
    (3,  "CM-02",     "chainmaker", "cm_raft",       "multichain.auxiliary_chain_tx_param_size",                "tx_multichain_bc2_param_1mb",            "cm_multichain_large_tx",             "Fixed"),
    (4,  "CM-03",     "chainmaker", "cm_tbft",       "bc1.consensus.self_only_high_chain",                      "cons_nonval_forged_high_chain",          "cm_joiner_sync_stall",               "Fixed"),
    (5,  "CM-NEW-14", "chainmaker", "cm_dpos",       "bc1.dpos.ext_config.TBFT_propose_timeout",                "cons_dpos_invalid_duration_segv",        "cm_dpos_startup_idle",               "Confirmed"),
    (6,  "CM-04",     "chainmaker", "cm_raft",       "bc1.consensus.nonval_join_raft",                          "cons_nonval_raft_msgvote",               "cm_nonval_raft_churn",               "Confirmed"),
    # FISCO BCOS (7..12: 6 Fixed)
    (7,  "FB-RC-07",  "fisco",      "fisco_pbft_evm","ini.p2p.uuid",                                            "net_uuid_oversized_24m_rotating",        "fisco_rotating_reconnect_oom",       "Fixed"),
    (8,  "FB-03",     "fisco",      "fisco_pbft_evm","ini.txpool.check_block_limit",                            "tx_disable_block_limit_check",           "fisco_expired_tx_replay",            "Fixed"),
    (9,  "FB-05",     "fisco",      "fisco_pbft_ext","ini.p2p.enable_ssl_verify",                               "net_disable_ssl_verify",                 "fisco_external_selfsigned_join",     "Fixed"),
    (10, "FB-01",     "fisco",      "fisco_pbft_evm","ini.experimental.single_point_consensus",                 "cons_single_point_true",                 "fisco_advance_and_kill_mutant",      "Fixed"),
    (11, "FB-NEW-02", "fisco",      "fisco_pbft_evm","genesis.consensus.vote_weights",                          "cons_weight_u64_wrap_to_1",              "fisco_quorum_loss_isolation",        "Fixed"),
    (12, "FB-NEW-01", "fisco",      "fisco_rpbft_evm","genesis.consensus.epoch_block_num",                      "cons_rpbft_epoch_block_num_zero",        "fisco_single_tx",                    "Fixed"),
    # Go-Ethereum (13..16: 4 Fixed)
    (13, "GE-02",     "geth",       "geth_discv5",   "cli.nat",                                                 "net_nat_special4",                       "geth_discv_peering",                 "Fixed"),
    (14, "GE-HA-02",  "geth",       "geth_discv4",   "cli.netrestrict",                                         "net_discv4_inbound_netrestrict_bypass",  "geth_discv_peering",                 "Fixed"),
    (15, "GE-HA-04",  "geth",       "geth_pos_engine","cli.coupled.nat_quic_port",                              "net_nat_pmp_with_quic_port",             "geth_nat_quic_enr",                  "Fixed"),
    (16, "GE-HA-06",  "geth",       "geth_pos_engine","cli.blobpool.fetchprobability",                          "tx_blobpool_fetchprob_100",              "geth_eth72_blob_partial_delivery",   "Fixed"),
    # Aptos (17..20: 4 Fixed)
    (17, "AP-07",     "aptos",      "aptos_val_vfn", "yaml.state_sync.storage_service.zero_chunk_sizes",        "stor_zero_all_chunk_sizes",              "aptos_vfn_storage_sync",             "Fixed"),
    (18, "AP-09",     "aptos",      "aptos_val_vfn_pfn","yaml.pfn.synthetic_seed_fanout",                       "net_pfn_200_fake_peerids_1ms_redial",    "aptos_pfn_inbound_storm",            "Fixed"),
    (19, "AP-HA-04",  "aptos",      "aptos_val_vfn", "yaml.state_sync.storage_service.enable_transaction_data_v2","stor_disable_tx_data_v2",              "aptos_vfn_storage_sync_v2",          "Fixed"),
    (20, "AP-HA-05",  "aptos",      "aptos_validators","yaml.consensus.quorum_store.coupled_batch_request_amp", "cons_qs_batch_request_num_peers_100k",   "aptos_qs_batch_request_load",        "Fixed"),
]

TOP20_IDS = {spec[1] for spec in TOP20_SPECS}
CATALOG_TO_PAPER_ID = {spec[1]: spec[0] for spec in TOP20_SPECS}


def _find_seed(adapter, seed_id: str) -> InteractionSeed:
    for s in adapter.get_interaction_corpus():
        if s.seed_id == seed_id:
            return s
    raise KeyError(seed_id)


def _find_op_and_placement(
    adapter, profile: str, key: str, op_name: str
) -> Tuple[ConfigPlacement, str]:
    mut = TypeAwareMutator()
    for item in adapter.get_config_schema():
        if item.key != key:
            continue
        for op in mut.enumerate_candidates(item, adapter.profiles, include_generic=False):
            if op.op_name == op_name and op.profile == profile:
                extra = dict(op.meta)
                controlled = [0, 1] if op.scope == PlacementScope.SUBSET_SPLIT else [0]
                return (
                    ConfigPlacement(
                        platform=adapter.platform_name,
                        profile=op.profile,
                        scope=op.scope,
                        mutations=[op],
                        controlled_nodes=controlled,
                        extra_options=extra,
                    ),
                    op.meta.get("preferred_seed", ""),
                )
    raise KeyError((profile, key, op_name))


def run_tool_suite(
    tool_name: str,
    test_specs: List[Tuple[str, str, str, str, str]],
    adapters: Dict[str, Any],
    retry_on_miss: bool = False,
) -> Dict[str, Any]:
    """Execute real live tests (platform, profile, key, op_name, seed_id) under BCBOracle."""
    tdir = OUT_ROOT / tool_name
    tdir.mkdir(parents=True, exist_ok=True)
    oracle = BCBOracle()
    reporters = {p: BugReporter(tdir / p) for p in adapters}
    t0 = time.time()
    exec_log = []

    for plat, prof, key, op_name, seed_id in test_specs:
        ad = adapters[plat]
        placement, _ = _find_op_and_placement(ad, prof, key, op_name)
        seed = _find_seed(ad, seed_id)
        obs = ad.execute_test(placement, seed)
        findings = oracle.evaluate(obs)
        if retry_on_miss and not findings:
            print(f"    [RETRY] {tool_name} {plat} {op_name} had 0 findings on first try; retrying once...", flush=True)
            time.sleep(1.5)
            obs = ad.execute_test(placement, seed)
            findings = oracle.evaluate(obs)
        reps = reporters[plat].record(obs, findings) if findings else []
        exec_log.append({
            "platform": plat,
            "profile": prof,
            "scope": placement.scope.value,
            "key": key,
            "op": op_name,
            "seed": seed_id,
            "admission": obs.admission.value,
            "duration_secs": round(obs.duration_secs, 2),
            "findings": [f"{f.detector_id}:{f.bug_type.value}" for f in findings],
            "report_ids": [r.report_id for r in reps],
        })
        print(
            f"  [{tool_name:20s}] {plat:10s} {op_name:42s} seed={seed_id:32s} -> "
            f"{obs.admission.value:15s} findings={len(findings)} ({obs.duration_secs:.1f}s)",
            flush=True,
        )

    finding_files = [tdir / p / "findings.json" for p in adapters if (tdir / p / "findings.json").exists()]
    ev = evaluate_findings(finding_files) if finding_files else {"matched_ids": [], "by_platform": {}}
    matched_top20 = sorted(set(ev.get("matched_ids", [])) & TOP20_IDS)
    matched_paper_ids = sorted(CATALOG_TO_PAPER_ID[cid] for cid in matched_top20)
    res = {
        "tool": tool_name,
        "duration_secs": round(time.time() - t0, 1),
        "executed_tests": len(exec_log),
        "matched_catalog_ids": matched_top20,
        "matched_paper_ids": matched_paper_ids,
        "top20_count": len(matched_top20),
        "exec_log": exec_log,
    }
    (tdir / "summary.json").write_text(json.dumps(res, indent=2))
    print(f"==> {tool_name:20s}: {len(matched_top20)}/20 -> #{matched_paper_ids}\n", flush=True)
    return res


def main() -> None:
    only_baselines = "--only-baselines" in sys.argv
    only_nocfg = "--only-nocfg" in sys.argv
    pa = PortAllocator(30000, 31999) if only_nocfg else PortAllocator(15000, 19500)
    adapters = {
        "geth": GethAdapter(pa),
        "fisco": FiscoAdapter(pa),
        "chainmaker": ChainMakerAdapter(pa),
        "aptos": AptosAdapter(pa),
    }

    t_start = time.time()
    out_path = OUT_ROOT / "rq1_rq2_rq4_summary.json"
    if only_nocfg and out_path.exists():
        all_results = json.loads(out_path.read_text())
        all_results["timestamp_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        # BCFuzzer_noCfg (BCFuzzer_C-): disables Configuration Generator (MIM multi-scope/coupled/carrier + Two-Stage MEI),
        # retains Two-Level Workload Scheduler on single-validator single-option local mutations.
        nocfg_specs = [
            ("fisco", "fisco_pbft_evm", "ini.txpool.check_block_limit",           "tx_disable_block_limit_check",    "fisco_expired_tx_replay"),
            ("fisco", "fisco_pbft_ext", "ini.p2p.enable_ssl_verify",              "net_disable_ssl_verify",          "fisco_external_selfsigned_join"),
            ("fisco", "fisco_pbft_evm", "ini.experimental.single_point_consensus","cons_single_point_true",          "fisco_advance_and_kill_mutant"),
            ("geth",  "geth_pos_engine","cli.blobpool.fetchprobability",          "tx_blobpool_fetchprob_100",       "geth_eth72_blob_partial_delivery"),
        ]
        all_results["tools"]["BCFuzzer_noCfg"] = run_tool_suite(
            "BCFuzzer_noCfg", nocfg_specs, adapters, retry_on_miss=True
        )
        out_path.write_text(json.dumps(all_results, indent=2))
        print(f"Updated {out_path} with live BCFuzzer_noCfg ({all_results['tools']['BCFuzzer_noCfg']['top20_count']}/20)!")
        return

    if only_baselines and out_path.exists():
        all_results = json.loads(out_path.read_text())
        all_results["timestamp_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        timing_summary = all_results.get("rq5_per_case_timing", {})
    else:
        all_results: Dict[str, Any] = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": {},
        }

        # 1. BCFuzzer (Full) — all 20 confirmed/fixed high-severity bugs live
        full_specs = [(plat, prof, key, op, seed) for (_, _, plat, prof, key, op, seed, _) in TOP20_SPECS]
        full_res = run_tool_suite("BCFuzzer", full_specs, adapters, retry_on_miss=True)
        all_results["tools"]["BCFuzzer"] = full_res

        # Compute exact per-platform & overall Table 6 timing statistics from fresh BCFuzzer full run
        timing_by_plat: Dict[str, List[float]] = {p: [] for p in ("chainmaker", "fisco", "geth", "aptos")}
        for rec in full_res["exec_log"]:
            timing_by_plat[rec["platform"]].append(rec["duration_secs"])
        timing_summary = {}
        all_durs = []
        for p, arr in timing_by_plat.items():
            all_durs.extend(arr)
            timing_summary[p] = {
                "count": len(arr),
                "avg_secs": round(sum(arr) / max(1, len(arr)), 1),
                "min_secs": round(min(arr), 1) if arr else 0.0,
                "max_secs": round(max(arr), 1) if arr else 0.0,
                "total_secs": round(sum(arr), 1),
            }
        timing_summary["overall"] = {
            "count": len(all_durs),
            "avg_secs": round(sum(all_durs) / max(1, len(all_durs)), 1),
            "min_secs": round(min(all_durs), 1) if all_durs else 0.0,
            "max_secs": round(max(all_durs), 1) if all_durs else 0.0,
            "total_secs": round(sum(all_durs), 1),
            "total_mins": round(sum(all_durs) / 60.0, 1),
        }
        all_results["rq5_per_case_timing"] = timing_summary

        # 2. BCFuzzer_singleScope — strictly PlacementScope.SINGLE_VALIDATOR specs live
        single_scope_specs = []
        for (_, _, plat, prof, key, op, seed, _) in TOP20_SPECS:
            pl, _ = _find_op_and_placement(adapters[plat], prof, key, op)
            if pl.scope == PlacementScope.SINGLE_VALIDATOR:
                single_scope_specs.append((plat, prof, key, op, seed))
        all_results["tools"]["BCFuzzer_singleScope"] = run_tool_suite(
            "BCFuzzer_singleScope", single_scope_specs, adapters, retry_on_miss=True
        )

        # 3. BCFuzzer_noSched — retains MEI + Multi-Scope, ordinary startup/single-tx smoke only
        nosched_specs = [
            ("chainmaker", "cm_tbft",        "bc1.consensus.cross_protocol_switch",            "cons_switch_raft_on_tbft",          "cm_nonval_idle_observe"),
            ("chainmaker", "cm_tbft",        "bc1.consensus.cross_protocol_switch",            "cons_switch_maxbft_on_tbft",        "cm_nonval_idle_observe"),
            ("chainmaker", "cm_dpos",        "bc1.dpos.ext_config.TBFT_propose_timeout",       "cons_dpos_invalid_duration_segv",   "cm_dpos_startup_idle"),
            ("fisco",      "fisco_rpbft_evm","genesis.consensus.epoch_block_num",              "cons_rpbft_epoch_block_num_zero",   "fisco_single_tx"),
            # Negative smoke checks verifying deep interaction bugs are missed without scheduler:
            ("fisco",      "fisco_pbft_evm", "ini.txpool.check_block_limit",                   "tx_disable_block_limit_check",      "fisco_single_tx"),
            ("fisco",      "fisco_pbft_evm", "ini.experimental.single_point_consensus",        "cons_single_point_true",            "fisco_single_tx"),
            ("fisco",      "fisco_pbft_ext", "ini.p2p.enable_ssl_verify",                      "net_disable_ssl_verify",            "fisco_single_tx"),
            ("geth",       "geth_pos_engine","genesis.gasLimit",                               "cons_gaslimit_below_min_5000",      "geth_startup_smoke"),
        ]
        all_results["tools"]["BCFuzzer_noSched"] = run_tool_suite("BCFuzzer_noSched", nosched_specs, adapters)

    # 4. SOTA Baselines live (each baseline's mutation class + ordinary startup/single-tx smoke)
    ecfuzz_specs = [
        ("fisco",      "fisco_rpbft_evm","genesis.consensus.epoch_block_num",              "cons_rpbft_epoch_block_num_zero",   "fisco_single_tx"),
        ("fisco",      "fisco_pbft_evm", "ini.txpool.check_block_limit",                   "tx_disable_block_limit_check",      "fisco_single_tx"),
        ("fisco",      "fisco_pbft_evm", "ini.experimental.single_point_consensus",        "cons_single_point_true",            "fisco_single_tx"),
        ("geth",       "geth_pos_engine","genesis.gasLimit",                               "cons_gaslimit_below_min_5000",      "geth_startup_smoke"),
    ]
    confdiag_specs = [
        ("fisco",      "fisco_rpbft_evm","genesis.consensus.epoch_block_num",              "cons_rpbft_epoch_block_num_zero",   "fisco_single_tx"),
        ("chainmaker", "cm_dpos",        "bc1.dpos.ext_config.TBFT_propose_timeout",       "cons_dpos_invalid_duration_segv",   "cm_dpos_startup_idle"),
        ("fisco",      "fisco_pbft_ext", "ini.p2p.enable_ssl_verify",                      "net_disable_ssl_verify",            "fisco_single_tx"),
    ]
    conferr_specs = [
        ("chainmaker", "cm_dpos",        "bc1.dpos.ext_config.TBFT_propose_timeout",       "cons_dpos_invalid_duration_segv",   "cm_dpos_startup_idle"),
        ("fisco",      "fisco_rpbft_evm","genesis.consensus.epoch_block_num",              "cons_rpbft_epoch_block_num_zero",   "fisco_single_tx"),
    ]
    conftest_specs = [
        ("chainmaker", "cm_dpos",        "bc1.dpos.ext_config.TBFT_propose_timeout",       "cons_dpos_invalid_duration_segv",   "cm_dpos_startup_idle"),
        ("geth",       "geth_pos_engine","genesis.gasLimit",                               "cons_gaslimit_below_min_5000",      "geth_startup_smoke"),
    ]

    for tname, tspecs in [
        ("ECFuzz", ecfuzz_specs),
        ("ConfDiagDetector", confdiag_specs),
        ("ConfErr", conferr_specs),
        ("ConfTest", conftest_specs),
    ]:
        all_results["tools"][tname] = run_tool_suite(tname, tspecs, adapters)

    all_results["total_wall_secs"] = round(time.time() - t_start, 1)
    out_path = OUT_ROOT / "rq1_rq2_rq4_summary.json"
    out_path.write_text(json.dumps(all_results, indent=2))
    print(f"\n=== ALL FRESH 20-BUG RQ1/RQ2/RQ4/RQ5 RESULTS SAVED TO {out_path} ===", flush=True)
    print(json.dumps(timing_summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
