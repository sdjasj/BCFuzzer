"""Multi-Dimensional BCB Oracle (Paper Sec. 3.3 + Optimization 5).

Implements 8 general distributed anomaly detectors mapped to the paper's 3 BugTypes:
  PeerFailure:
    D1: Process Crash / Signal / Panic Detector (Go, C++, Rust; startup & runtime)
    D2: Resource Exhaustion / Memory Leak / OOM / CPU Spin / Log Storm Detector
    D3: Security / Network / Authentication Boundary Violation Detector
  ProgressFailure:
    D4: Liveness Stall / Deadlock / Sync Hang Detector
    D5: Consensus Safety / Fork Split / BFT Quorum Violation Detector
    D6: Consensus Instability / Empty Block / Quota Collapse / TxPool Overflow / Amplification
  TransactionFailure:
    D7: Transaction Replay / Systematic Write Failure / Missing Genesis System Contract
    D8: Silent Configuration Discrepancy / Metadata Mismatch Detector
"""

from __future__ import annotations

import re
from typing import List, Tuple

from bcfuzzer.core.models import (
    AdmissionStatus,
    AnomalyFinding,
    BugType,
    ExecutionObservation,
)

CRASH_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("rust_panic", re.compile(r"panicked at [^\n]+")),
    ("go_worker_panic", re.compile(r"worker exits from a panic:\s*(.+)")),
    ("go_panic", re.compile(r"(?m)^panic:\s*(.+)|\bpanic: (?!:)(.+)")),
    ("sigsegv", re.compile(r"signal SIGSEGV|Segmentation fault|invalid memory address")),
    ("sigfpe", re.compile(r"SIGFPE|trap divide error|Floating point exception")),
    ("sigabrt_heap", re.compile(r"free\(\): invalid pointer|double free|corrupted size|SIGABRT")),
)


class BCBOracle:
    """Evaluates an ExecutionObservation against 8 general distributed invariants."""

    def evaluate(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        if obs.admission == AdmissionStatus.CLEAN_REJECTED:
            return []

        findings: List[AnomalyFinding] = []
        findings.extend(self._detect_d1_crashes(obs))
        findings.extend(self._detect_d2_resources(obs))
        findings.extend(self._detect_d3_security_boundaries(obs))
        findings.extend(self._detect_d4_liveness_stalls(obs))
        findings.extend(self._detect_d5_safety_violations(obs))
        findings.extend(self._detect_d6_degradation(obs))
        findings.extend(self._detect_d7_tx_and_state(obs))
        findings.extend(self._detect_d8_config_audit(obs))
        return findings

    # ------------------------------------------------------------------
    # D1: Crash / Signal / Panic (PeerFailure)
    # ------------------------------------------------------------------
    def _detect_d1_crashes(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        crashed_nodes = []
        signatures = []
        for n in obs.nodes:
            if n.metrics.get("intentionally_stopped"):
                continue
            combined_log = (n.stderr_excerpt or "") + "\n" + (n.log_excerpt or "")
            matched_sig = None
            for label, pat in CRASH_PATTERNS:
                m = pat.search(combined_log)
                if m:
                    matched_sig = f"{label}: {m.group(0)[:180]}"
                    break
            unexpected_exit = (not n.alive) and (n.exit_code not in (None, 0))
            oom_killed = n.exit_code in (-9, 137) or bool(n.metrics.get("oom_killed"))
            # OOM kills are classified under D2 (Resource Exhaustion), unless also panic
            if unexpected_exit and oom_killed and not matched_sig:
                continue
            if unexpected_exit or matched_sig:
                crashed_nodes.append(n.node_id)
                signatures.append(
                    {
                        "node": n.node_id,
                        "role": n.role,
                        "exit_code": n.exit_code,
                        "signature": matched_sig or f"unexpected_exit({n.exit_code})",
                    }
                )

        if not crashed_nodes:
            return []

        honest_hit = any(
            n.node_id in crashed_nodes and n.role in ("honest", "vfn", "joiner")
            for n in obs.nodes
        )
        severity = "critical" if honest_hit or len(crashed_nodes) >= 2 else "high"
        first_sig = signatures[0]["signature"]
        return [
            AnomalyFinding(
                bug_type=BugType.PEER_FAILURE,
                detector_id="D1",
                title=f"Uncaught node crash/panic ({first_sig[:80]})",
                severity=severity,
                summary=(
                    f"{len(crashed_nodes)} node(s) crashed/panicked: "
                    + "; ".join(f"{s['node']}({s['role']},rc={s['exit_code']}): {s['signature']}" for s in signatures[:4])
                ),
                evidence={"crashes": signatures, "admission": obs.admission.value},
                affected_nodes=crashed_nodes,
            )
        ]

    # ------------------------------------------------------------------
    # D2: Resource Exhaustion / OOM / RSS Leak / CPU Spin / Log Storm
    # ------------------------------------------------------------------
    def _detect_d2_resources(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        out: List[AnomalyFinding] = []

        # 2a. Honest/peer OOM kill or monotonic RSS leak
        oom_nodes = []
        leak_nodes = []
        for n in obs.nodes:
            if n.metrics.get("intentionally_stopped"):
                continue
            if n.role in ("honest", "vfn", "joiner") and (
                n.metrics.get("oom_killed") or (not n.alive and n.exit_code in (-9, 137))
            ):
                oom_nodes.append(n)
            elif n.role in ("honest", "vfn", "joiner") and len(n.rss_series_mb) >= 3:
                delta = n.rss_series_mb[-1] - n.rss_series_mb[0]
                increasing = sum(
                    1
                    for a, b in zip(n.rss_series_mb, n.rss_series_mb[1:])
                    if b >= a - 5.0
                )
                if delta >= 200.0 and increasing >= max(2, int(0.7 * (len(n.rss_series_mb) - 1))):
                    leak_nodes.append((n, delta))

        if oom_nodes:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D2",
                    title="Remote/cross-node OOM kill on honest peer",
                    severity="critical",
                    summary=", ".join(
                        f"{n.node_id} killed (rc={n.exit_code}, peak_rss={n.peak_rss_mb:.1f} MiB)"
                        for n in oom_nodes
                    ),
                    evidence={
                        "oom_nodes": [
                            {
                                "node": n.node_id,
                                "exit_code": n.exit_code,
                                "peak_rss_mb": round(n.peak_rss_mb, 1),
                                "rss_series_mb": [round(x, 1) for x in n.rss_series_mb],
                            }
                            for n in oom_nodes
                        ]
                    },
                    affected_nodes=[n.node_id for n in oom_nodes],
                )
            )
        elif leak_nodes:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D2",
                    title="Unbounded monotonic memory leak on honest peer",
                    severity="critical",
                    summary=", ".join(
                        f"{n.node_id} RSS +{d:.1f} MiB (peak {n.peak_rss_mb:.1f} MiB)"
                        for n, d in leak_nodes
                    ),
                    evidence={
                        "leak_nodes": [
                            {
                                "node": n.node_id,
                                "delta_mb": round(d, 1),
                                "rss_series_mb": [round(x, 1) for x in n.rss_series_mb],
                            }
                            for n, d in leak_nodes
                        ]
                    },
                    affected_nodes=[n.node_id for n, _ in leak_nodes],
                )
            )

        # 2b. Startup infinite CPU hang (node alive, RPC never ready, high CPU)
        if obs.admission == AdmissionStatus.STARTUP_CRASH_OR_HANG:
            spin_nodes = [
                n
                for n in obs.nodes
                if n.alive and (n.cpu_cores_avg >= 0.75 or n.metrics.get("startup_cpu_hang"))
            ]
            if spin_nodes:
                out.append(
                    AnomalyFinding(
                        bug_type=BugType.PEER_FAILURE,
                        detector_id="D2",
                        title="Startup infinite CPU spin hang (RPC never ready)",
                        severity="high",
                        summary=", ".join(
                            f"{n.node_id} alive with {n.cpu_cores_avg * 100:.0f}% CPU and unready RPC"
                            for n in spin_nodes
                        ),
                        evidence={
                            "admission_detail": obs.admission_detail,
                            "spin_nodes": [
                                {"node": n.node_id, "cpu_cores": round(n.cpu_cores_avg, 2)}
                                for n in spin_nodes
                            ],
                        },
                        affected_nodes=[n.node_id for n in spin_nodes],
                    )
                )

        # 2c. Cross-node CPU / handshake / FD / log storm on honest peer
        storm_nodes = []
        for n in obs.nodes:
            if n.role not in ("honest", "vfn", "joiner"):
                continue
            cpu_ratio = (
                n.cpu_cores_avg / n.cpu_cores_baseline
                if n.cpu_cores_baseline > 0.05
                else 0.0
            )
            inbound_storm = max(
                int(n.metrics.get("inbound_conn_events", 0)),
                int(n.metrics.get("tiebreak_drops", 0)),
            )
            log_mb = n.log_bytes / (1024.0 * 1024.0)
            msg_storm = int(n.metrics.get("consensus_msg_storm_count", 0))
            if (
                inbound_storm >= 1000
                or (cpu_ratio >= 2.3 and n.cpu_cores_avg >= 1.0)
                or log_mb >= 50.0
                or msg_storm >= 50000
            ):
                storm_nodes.append(
                    {
                        "node": n.node_id,
                        "cpu_ratio": round(cpu_ratio, 2),
                        "cpu_cores_avg": round(n.cpu_cores_avg, 2),
                        "inbound_conn_events": inbound_storm,
                        "log_mb": round(log_mb, 1),
                        "msg_storm": msg_storm,
                        "peak_fds": n.peak_fds,
                        "rss_delta_mb": round(n.peak_rss_mb - n.baseline_rss_mb, 1),
                    }
                )
        if storm_nodes:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D2",
                    title="Cross-node resource/connection/log exhaustion storm",
                    severity="critical" if any(s["inbound_conn_events"] >= 1000 for s in storm_nodes) else "high",
                    summary=f"Resource storm observed on {len(storm_nodes)} peer(s): {storm_nodes[0]}",
                    evidence={"storm_nodes": storm_nodes},
                    affected_nodes=[s["node"] for s in storm_nodes],
                )
            )

        # 2d. Permanent in-memory fetcher state leak (entries remain allocated with zero peers)
        nm = obs.network_metrics
        if nm.get("leaked_fetcher_hashes", 0) > 0:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D2",
                    title="Permanent in-memory fetcher state leak after partial cell delivery",
                    severity="high",
                    summary=nm.get(
                        "fetcher_leak_summary",
                        f"BlobFetcher retained {nm['leaked_fetcher_hashes']} unrecoverable hash(es) with 0 connected peers",
                    ),
                    evidence=dict(nm),
                    affected_nodes=list(nm.get("affected_nodes", ["node0"])),
                )
            )

        return out

    # ------------------------------------------------------------------
    # D3: Security / Network / Authentication Boundary Violations
    # ------------------------------------------------------------------
    def _detect_d3_security_boundaries(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        out: List[AnomalyFinding] = []
        nm = obs.network_metrics
        tm = obs.tx_results

        if nm.get("unverified_outbound_dials", 0) > 0:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D3",
                    title="Unverified outbound network dial/probe to advertised IP",
                    severity="critical" if nm.get("bypassed_netrestrict") or nm.get("special4_dialed") else "high",
                    summary=nm.get(
                        "outbound_dial_summary",
                        f"Honest peer initiated {nm['unverified_outbound_dials']} unverified outbound dial(s)",
                    ),
                    evidence=dict(nm),
                    affected_nodes=list(nm.get("affected_nodes", ["honest"])),
                )
            )

        if nm.get("untrusted_peer_in_honest_router", 0) > 0:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D3",
                    title="Untrusted external peer penetrated honest mTLS routing tables",
                    severity="critical",
                    summary=nm.get(
                        "router_penetration_summary",
                        f"Self-signed peer appeared in {nm['untrusted_peer_in_honest_router']} honest router table(s)",
                    ),
                    evidence=dict(nm),
                    affected_nodes=list(nm.get("affected_nodes", ["honest"])),
                )
            )

        if nm.get("enr_nat_port_mismatch"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D3",
                    title="NAT port-mapping ENR corruption (unmapped enr.QUIC / overwritten enr.UDP)",
                    severity="high",
                    summary=nm.get(
                        "enr_mismatch_summary",
                        "Peer-visible ENR advertises local QUIC port and/or overwrites discovery UDP port with QUIC mapping",
                    ),
                    evidence=dict(nm),
                    affected_nodes=list(nm.get("affected_nodes", ["node0", "node1"])),
                )
            )

        if tm.get("unauthorized_cert_tx_committed"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PEER_FAILURE,
                    detector_id="D3",
                    title="Unauthorized/misused TLS-only certificate tx committed across honest nodes",
                    severity="critical",
                    summary=tm.get(
                        "unauthorized_cert_summary",
                        "Transaction signed by misused TLS client cert was committed by honest peers",
                    ),
                    evidence=dict(tm),
                    affected_nodes=list(tm.get("affected_nodes", ["honest"])),
                )
            )

        return out

    # ------------------------------------------------------------------
    # D4: Liveness Stall / Deadlock / Sync Hang (ProgressFailure)
    # ------------------------------------------------------------------
    def _detect_d4_liveness_stalls(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        out: List[AnomalyFinding] = []
        cm = obs.consensus_metrics

        if cm.get("honest_stalled"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D4",
                    title=cm.get("stall_title", "Honest network consensus liveness stall / deadlock"),
                    severity=cm.get("stall_severity", "high"),
                    summary=cm.get("stall_summary", "Honest nodes stopped advancing block height"),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("stalled_nodes", ["honest"])),
                )
            )

        if cm.get("sync_peer_stalled"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D4",
                    title=cm.get("sync_stall_title", "Honest syncing peer/VFN/joiner stalled"),
                    severity="high",
                    summary=cm.get(
                        "sync_stall_summary",
                        "Syncing peer remained stuck at height/version 0 while peers advanced",
                    ),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("stalled_sync_nodes", ["sync_peer"])),
                )
            )

        return out

    # ------------------------------------------------------------------
    # D5: Consensus Safety / Fork Split / BFT Quorum Violation
    # ------------------------------------------------------------------
    def _detect_d5_safety_violations(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        out: List[AnomalyFinding] = []
        cm = obs.consensus_metrics

        if cm.get("consensus_split"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D5",
                    title="Live consensus split across peered nodes",
                    severity="critical",
                    summary=cm.get(
                        "split_summary",
                        "Connected peers disagreed VALID vs INVALID on identical block without disconnecting",
                    ),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("split_nodes", ["group_a", "group_b"])),
                )
            )

        if cm.get("quorum_safety_violated"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D5",
                    title="BFT quorum safety violation (isolated minority commits block)",
                    severity="critical",
                    summary=cm.get(
                        "quorum_summary",
                        "Single isolated validator committed new block with remaining peers offline",
                    ),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("quorum_nodes", ["node0"])),
                )
            )

        return out

    # ------------------------------------------------------------------
    # D6: Consensus Churn / Empty Blocks / Quota Collapse / Overflow / Amplification
    # ------------------------------------------------------------------
    def _detect_d6_degradation(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        out: List[AnomalyFinding] = []
        cm = obs.consensus_metrics
        tm = obs.tx_results

        if cm.get("honest_view_changes", 0) >= 5 and not cm.get("honest_stalled"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D6",
                    title="Cross-node PBFT/consensus view-change disturbance",
                    severity="medium",
                    summary=cm.get(
                        "view_change_summary",
                        f"Honest peers recorded {cm['honest_view_changes']} abnormal view-change requests",
                    ),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("affected_nodes", ["honest"])),
                )
            )

        if cm.get("raft_leader_churn"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D6",
                    title="Honest Raft leader forced to step down (term inflation/churn)",
                    severity="high",
                    summary=cm.get(
                        "raft_churn_summary",
                        "Non-validator higher-term MsgVote caused honest Raft leader loss",
                    ),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("affected_nodes", ["honest"])),
                )
            )

        if cm.get("empty_block_with_pending_txs"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D6",
                    title="Proposer produced valid empty block despite pending transactions",
                    severity="medium",
                    summary=cm.get(
                        "empty_block_summary",
                        "Mutated proposer sealed 0-tx block while valid transactions waited in txpool",
                    ),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("affected_nodes", ["proposer", "honest"])),
                )
            )

        if cm.get("quota_collapse_blocks", 0) >= 2:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D6",
                    title="Block transaction quota collapse under heterogeneous batch pool",
                    severity="medium",
                    summary=cm.get(
                        "quota_collapse_summary",
                        f"{cm['quota_collapse_blocks']} consecutive blocks severely underfilled despite backlog",
                    ),
                    evidence=dict(cm),
                    affected_nodes=list(cm.get("affected_nodes", ["honest"])),
                )
            )

        if tm.get("honest_txpool_full_rejections", 0) > 0:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D6",
                    title="Honest peer txpool overflow rejecting legitimate RPCs",
                    severity="high",
                    summary=tm.get(
                        "txpool_full_summary",
                        f"Honest peer rejected {tm['honest_txpool_full_rejections']} legitimate RPCs with txpool full",
                    ),
                    evidence=dict(tm),
                    affected_nodes=list(tm.get("affected_nodes", ["honest"])),
                )
            )

        if cm.get("honest_inbound_rpc_saturated", 0) >= 50 or tm.get("honest_redundant_verifications", 0) >= 20:
            out.append(
                AnomalyFinding(
                    bug_type=BugType.PROGRESS_FAILURE,
                    detector_id="D6",
                    title="Cross-node RPC saturation / redundant verification amplification",
                    severity="medium",
                    summary=cm.get("amplification_summary")
                    or tm.get("amplification_summary")
                    or "Honest peers suffered cross-node RPC/verification amplification",
                    evidence={"consensus": dict(cm), "tx": dict(tm)},
                    affected_nodes=list(
                        cm.get("affected_nodes") or tm.get("affected_nodes") or ["honest"]
                    ),
                )
            )

        return out

    # ------------------------------------------------------------------
    # D7: Transaction Replay / Systematic Write Failure / Missing SysContract
    # ------------------------------------------------------------------
    def _detect_d7_tx_and_state(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        out: List[AnomalyFinding] = []
        tm = obs.tx_results

        if tm.get("expired_tx_replayed"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.TRANSACTION_FAILURE,
                    detector_id="D7",
                    title="Expired historical transaction replayed across all honest nodes",
                    severity="critical",
                    summary=tm.get(
                        "replay_summary",
                        "Expired transaction executed twice and overwrote historical receipt across peers",
                    ),
                    evidence=dict(tm),
                    affected_nodes=list(tm.get("affected_nodes", ["honest"])),
                )
            )

        if tm.get("systematic_tx_failure"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.TRANSACTION_FAILURE,
                    detector_id="D7",
                    title=tm.get("tx_fail_title", "Systematic failure/revert of legitimate write transactions"),
                    severity="high",
                    summary=tm.get(
                        "tx_fail_summary",
                        "Valid transactions unconditionally failed/reverted across honest nodes",
                    ),
                    evidence=dict(tm),
                    affected_nodes=list(tm.get("affected_nodes", ["honest"])),
                )
            )

        if tm.get("genesis_syscontract_broken"):
            out.append(
                AnomalyFinding(
                    bug_type=BugType.TRANSACTION_FAILURE,
                    detector_id="D7",
                    title="Genesis system/governance contract silently reverted and missing",
                    severity="high",
                    summary=tm.get(
                        "syscontract_summary",
                        "System governance contract deployment silently failed at Block 0",
                    ),
                    evidence=dict(tm),
                    affected_nodes=list(tm.get("affected_nodes", ["honest"])),
                )
            )

        return out

    # ------------------------------------------------------------------
    # D8: Silent Configuration Discrepancy / Metadata Mismatch
    # ------------------------------------------------------------------
    def _detect_d8_config_audit(self, obs: ExecutionObservation) -> List[AnomalyFinding]:
        ca = obs.config_audit
        if not ca.get("silent_mismatch"):
            return []
        return [
            AnomalyFinding(
                bug_type=BugType.TRANSACTION_FAILURE,
                detector_id="D8",
                title=ca.get("title", "Silent configuration drop & metadata discrepancy"),
                severity="medium",
                summary=ca.get(
                    "summary",
                    "Loaded/advertised configuration parameter contradicts runtime enforced value",
                ),
                evidence=dict(ca),
                affected_nodes=list(ca.get("affected_nodes", ["honest"])),
            )
        ]
