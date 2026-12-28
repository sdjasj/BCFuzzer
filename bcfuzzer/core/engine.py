"""BCFuzzer Engine: Closed-Loop Orchestrator (Paper Fig. 1 + Sec. 3 & 4).

Connects:
  1. Test Case Generator (ConfigSchema + TypeAwareMutator + MutationEligibilityIdentifier)
  2. Two-Level Type-Aware Configuration Scheduler (Exploration + Fuzzing workers, Outer + Inner)
  3. PlatformAdapter (Geth / FISCO BCOS / ChainMaker / Aptos)
  4. Multi-Dimensional BCB Oracle (D1..D8 -> PeerFailure / ProgressFailure / TransactionFailure)
  5. BugReporter (JSON + Markdown findings + MEI statistics)
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import random
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from bcfuzzer.adapters.base import PlatformAdapter
from bcfuzzer.core.mei import MutationEligibilityIdentifier
from bcfuzzer.core.models import AdmissionStatus, BugReport
from bcfuzzer.core.mutator import TypeAwareMutator
from bcfuzzer.core.scheduler import TypeAwareScheduler
from bcfuzzer.oracle.bcb_oracle import BCBOracle
from bcfuzzer.oracle.reporter import BugReporter


@dataclass
class FuzzConfig:
    """Execution parameters for a BCFuzzer campaign."""

    strategy: str = "fuzz"          # "fuzz" or "systematic"
    max_iterations: int = 100       # Total test executions (0 = until systematic exhausted)
    timeout_secs: int = 0           # Optional wall-clock budget (0 = unlimited)
    workers: int = 1                # Parallel worker count
    exploration_ratio: float = 0.35 # Fraction of workers assigned to exploration (Paper: fewer exploration than fuzzing)
    seed: int = 42
    output_dir: Path = Path(os.environ.get("BCFUZZER_OUTPUT", "results/run"))
    verbose: bool = True
    include_generic_primitives: bool = True
    profile_filter: Optional[List[str]] = None
    key_filter: Optional[List[str]] = None
    scope_filter: Optional[List[str]] = None
    disable_mei: bool = False
    single_option_only: bool = False


@dataclass
class CampaignSummary:
    """Metrics recorded at the end of a fuzzing campaign."""

    platform: str
    strategy: str
    iterations_executed: int
    duration_secs: float
    admission_counts: Dict[str, int]
    mei_stats: Dict[str, int]
    unique_findings: int
    reports: List[BugReport] = field(default_factory=list)


class BCFuzzerEngine:
    """Main closed-loop fuzzing engine faithful to BCFuzzer architecture."""

    def __init__(self, adapter: PlatformAdapter, config: FuzzConfig):
        self.adapter = adapter
        self.config = config
        self.rng = random.Random(config.seed)

        schema = adapter.get_config_schema()
        if config.key_filter:
            kf = set(config.key_filter)
            schema = [item for item in schema if item.key in kf]

        profiles = list(adapter.profiles)
        if config.profile_filter:
            pf = set(config.profile_filter)
            profiles = [p for p in profiles if p in pf]

        self.mutator = TypeAwareMutator(rng=self.rng)
        initial_ops = []
        sf = set(config.scope_filter) if config.scope_filter else None
        for item in schema:
            if config.single_option_only and (
                item.value_kind.value == "coupled"
                or bool(item.coupled_keys)
                or item.carrier.value in ("multichain", "genesis")
            ):
                continue
            for op in self.mutator.enumerate_candidates(
                item,
                profiles,
                include_generic=config.include_generic_primitives,
            ):
                if sf is not None and op.scope.value not in sf:
                    continue
                if config.single_option_only and op.meta.get("rotating_uuid"):
                    continue
                initial_ops.append(op)

        if config.profile_filter:
            pf = set(config.profile_filter)
            initial_ops = [op for op in initial_ops if op.profile in pf]

        self.mei = MutationEligibilityIdentifier(initial_ops)
        self.scheduler = TypeAwareScheduler(
            platform=adapter.platform_name,
            mei=self.mei,
            interactions=adapter.get_interaction_corpus(),
            profiles=profiles,
            max_controlled_nodes=adapter.max_controlled_nodes,
            strategy=config.strategy,
            rng=self.rng,
        )
        self.oracle = BCBOracle()
        self.reporter = BugReporter(config.output_dir)

        self._lock = threading.Lock()
        self._iterations = 0
        self._admission_counts: Dict[str, int] = {s.value: 0 for s in AdmissionStatus}
        self._execution_log: List[Dict[str, Any]] = []

    def _log(self, msg: str) -> None:
        if self.config.verbose:
            print(msg, flush=True)

    def run(self) -> CampaignSummary:
        start_time = time.time()
        self.config.output_dir.mkdir(parents=True, exist_ok=True)
        stop_event = threading.Event()

        num_workers = max(1, self.config.workers)
        if num_workers == 1:
            worker_roles = ["exploration"]
        else:
            n_exp = max(1, int(round(num_workers * self.config.exploration_ratio)))
            if n_exp >= num_workers:
                n_exp = num_workers - 1
            worker_roles = ["exploration"] * n_exp + ["fuzzing"] * (num_workers - n_exp)

        self._log(
            f"[BCFuzzer] Starting {self.adapter.platform_name} | strategy={self.config.strategy} "
            f"| ops={len(self.mei.unexplored)} | workers={num_workers} ({worker_roles})"
        )

        def worker_loop(worker_idx: int, role: str) -> None:
            while not stop_event.is_set():
                if self.config.timeout_secs > 0 and (time.time() - start_time) >= self.config.timeout_secs:
                    stop_event.set()
                    break

                with self._lock:
                    if self.config.max_iterations > 0 and self._iterations >= self.config.max_iterations:
                        stop_event.set()
                        break

                # For single-worker fuzz mode, alternate exploration & fuzzing once inconsistent items exist
                effective_role = role
                if num_workers == 1 and self.config.strategy == "fuzz":
                    if self.mei.inconsistent_keys() and (self._iterations % 3 != 0):
                        effective_role = "fuzzing"

                task = self.scheduler.next_task(worker_role=effective_role)
                if task is None:
                    break
                placement, interaction = task

                with self._lock:
                    if self.config.max_iterations > 0 and self._iterations >= self.config.max_iterations:
                        stop_event.set()
                        break
                    self._iterations += 1
                    iter_no = self._iterations

                mut_desc = ", ".join(f"{m.item_key}={m.op_name}" for m in placement.mutations)
                self._log(
                    f"[#{iter_no:03d}][W{worker_idx}:{effective_role}] "
                    f"profile={placement.profile} scope={placement.scope.value} "
                    f"mut=({mut_desc}) seed={interaction.seed_id}"
                )

                t0 = time.time()
                try:
                    obs = self.adapter.execute_test(placement, interaction)
                except Exception as exc:
                    self._log(f"[#{iter_no:03d}] ERROR during adapter execution: {exc}")
                    with self._lock:
                        self._execution_log.append(
                            {
                                "iter": iter_no,
                                "profile": placement.profile,
                                "mutations": [m.item_key for m in placement.mutations],
                                "seed": interaction.seed_id,
                                "error": str(exc),
                            }
                        )
                    continue
                if obs.duration_secs <= 0:
                    obs.duration_secs = time.time() - t0

                # 1. Update MEI & ConfigFilePool strictly from admission result (Paper Sec. 3.2)
                if not self.config.disable_mei:
                    self.scheduler.record_result(placement, obs.admission)

                # 2. Evaluate Oracle (without Two-Stage MEI, naive admission discards startup anomalies)
                if self.config.disable_mei and obs.admission != AdmissionStatus.ADMITTED:
                    findings = []
                else:
                    findings = self.oracle.evaluate(obs)
                new_reports = self.reporter.record(obs, findings) if findings else []

                with self._lock:
                    self._admission_counts[obs.admission.value] = (
                        self._admission_counts.get(obs.admission.value, 0) + 1
                    )
                    self._execution_log.append(
                        {
                            "iter": iter_no,
                            "worker_role": effective_role,
                            "profile": placement.profile,
                            "scope": placement.scope.value,
                            "placement_hash": placement.placement_hash(),
                            "mutations": [
                                {"key": m.item_key, "op": m.op_name, "value": m.value}
                                for m in placement.mutations
                            ],
                            "seed_id": interaction.seed_id,
                            "admission": obs.admission.value,
                            "duration_secs": round(obs.duration_secs, 2),
                            "findings": [
                                {
                                    "detector": f.detector_id,
                                    "bug_type": f.bug_type.value,
                                    "title": f.title,
                                }
                                for f in findings
                            ],
                            "new_reports": [r.report_id for r in new_reports],
                        }
                    )

                status_tag = (
                    f"FOUND {len(findings)} ({', '.join(f.detector_id + ':' + f.bug_type.value for f in findings)})"
                    if findings
                    else "OK"
                )
                self._log(
                    f"[#{iter_no:03d}] admission={obs.admission.value} dur={obs.duration_secs:.1f}s -> {status_tag}"
                )

        if num_workers == 1:
            worker_loop(0, worker_roles[0])
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=num_workers) as pool:
                futs = [pool.submit(worker_loop, idx, r) for idx, r in enumerate(worker_roles)]
                for fut in concurrent.futures.as_completed(futs):
                    fut.result()

        total_dur = time.time() - start_time
        summary = CampaignSummary(
            platform=self.adapter.platform_name,
            strategy=self.config.strategy,
            iterations_executed=self._iterations,
            duration_secs=round(total_dur, 2),
            admission_counts=dict(self._admission_counts),
            mei_stats=self.mei.stats(),
            unique_findings=len(self.reporter.reports),
            reports=list(self.reporter.reports),
        )
        self._persist_summary(summary)
        self._log(
            f"[BCFuzzer] Finished {self.adapter.platform_name} in {total_dur:.1f}s | "
            f"iters={self._iterations} | findings={summary.unique_findings} | MEI={summary.mei_stats}"
        )
        return summary

    def _persist_summary(self, summary: CampaignSummary) -> None:
        meta = {
            "platform": summary.platform,
            "strategy": summary.strategy,
            "iterations_executed": summary.iterations_executed,
            "duration_secs": summary.duration_secs,
            "admission_counts": summary.admission_counts,
            "mei_stats": summary.mei_stats,
            "unique_findings": summary.unique_findings,
            "execution_log": self._execution_log,
        }
        (self.config.output_dir / "campaign_summary.json").write_text(
            json.dumps(meta, indent=2, default=str)
        )
