"""Mutation Eligibility Identifier (MEI) — Paper Sec. 3.1.2 + Two-Stage Admission Optimization.

Maintains:
  - UnexploredSet
  - MutationValidSet
  - MutationInvalidSet

Classifies each configuration item key as:
  - 'inconsistent': at least one alternative value accepted into network (|V_i| >= 1)
  - 'consistent':   0 valid mutations and >= CONSISTENT_THRESHOLD (default 10) clean rejections
  - 'unknown':      still under exploration

Optimization 1 (Two-Stage Admission):
  - Clean validation/parsing errors -> AdmissionStatus.CLEAN_REJECTED -> recorded in MutationInvalidSet.
  - Post-parse startup crashes/panics/CPU hangs -> AdmissionStatus.STARTUP_CRASH_OR_HANG -> NOT treated
    as a benign consistent-item rejection; forwarded immediately to the BCB Oracle!
  - Interaction-time BCB failures do NOT poison MEI sets (strictly decoupled per Paper Sec. 3.2).
"""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Set, Tuple

from bcfuzzer.core.models import AdmissionStatus, MutationOp


class MutationEligibilityIdentifier:
    """Tracks admission outcomes and classifies configuration items as consistent/inconsistent."""

    CONSISTENT_THRESHOLD = 10  # Exact threshold from BCFuzzer Paper Sec. 3.1.2

    def __init__(self, initial_ops: Sequence[MutationOp]):
        self._lock = threading.Lock()
        self.unexplored: Dict[str, MutationOp] = {op.signature(): op for op in initial_ops}
        self.valid_set: Dict[str, MutationOp] = {}
        self.invalid_set: Dict[str, MutationOp] = {}
        self.startup_anomaly_set: Dict[str, MutationOp] = {}

        # Per item_key tracking: valid values V_i and invalid counts
        self._valid_by_key: Dict[str, List[MutationOp]] = defaultdict(list)
        self._invalid_count_by_key: Dict[str, int] = defaultdict(int)
        self._all_ops_by_key: Dict[str, List[MutationOp]] = defaultdict(list)
        for op in initial_ops:
            self._all_ops_by_key[op.item_key].append(op)

    def record_admission(self, ops: Sequence[MutationOp], status: AdmissionStatus) -> None:
        """Update MEI sets strictly from node-admission feedback (never interaction results)."""
        with self._lock:
            for op in ops:
                sig = op.signature()
                self.unexplored.pop(sig, None)
                if status == AdmissionStatus.ADMITTED:
                    if sig not in self.valid_set:
                        self.valid_set[sig] = op
                        self._valid_by_key[op.item_key].append(op)
                elif status == AdmissionStatus.CLEAN_REJECTED:
                    if sig not in self.invalid_set:
                        self.invalid_set[sig] = op
                        self._invalid_count_by_key[op.item_key] += 1
                elif status == AdmissionStatus.STARTUP_CRASH_OR_HANG:
                    # Do NOT mark key as consistent/invalid; record separately so we don't re-spin endlessly
                    self.startup_anomaly_set[sig] = op

    def is_consistent(self, item_key: str) -> bool:
        with self._lock:
            return (
                len(self._valid_by_key[item_key]) == 0
                and self._invalid_count_by_key[item_key] >= self.CONSISTENT_THRESHOLD
            )

    def is_inconsistent(self, item_key: str) -> bool:
        with self._lock:
            return len(self._valid_by_key[item_key]) > 0

    def valid_count(self, item_key: str) -> int:
        with self._lock:
            return len(self._valid_by_key[item_key])

    def p_unexplored(self, item_key: str) -> float:
        """Paper Sec. 3.2 Eq. (1): P_unexplored(i) = 1 / (|V_i| + 1)."""
        return 1.0 / (self.valid_count(item_key) + 1.0)

    def get_valid_ops(self, item_key: Optional[str] = None) -> List[MutationOp]:
        with self._lock:
            if item_key is None:
                return list(self.valid_set.values())
            return list(self._valid_by_key[item_key])

    def get_unexplored_ops(
        self,
        item_key: Optional[str] = None,
        profile: Optional[str] = None,
        exclude_consistent: bool = True,
    ) -> List[MutationOp]:
        with self._lock:
            result = []
            for op in self.unexplored.values():
                if item_key is not None and op.item_key != item_key:
                    continue
                if profile is not None and op.profile != profile:
                    continue
                if exclude_consistent and (
                    len(self._valid_by_key[op.item_key]) == 0
                    and self._invalid_count_by_key[op.item_key] >= self.CONSISTENT_THRESHOLD
                ):
                    continue
                result.append(op)
            return result

    def inconsistent_keys(self) -> List[str]:
        with self._lock:
            return [k for k, v in self._valid_by_key.items() if len(v) > 0]

    def consistent_keys(self) -> List[str]:
        with self._lock:
            return [
                k
                for k, cnt in self._invalid_count_by_key.items()
                if cnt >= self.CONSISTENT_THRESHOLD and len(self._valid_by_key[k]) == 0
            ]

    def is_invalid_op(self, op: MutationOp) -> bool:
        with self._lock:
            return op.signature() in self.invalid_set

    def stats(self) -> Dict[str, int]:
        with self._lock:
            total_keys = len(self._all_ops_by_key)
            inconsistent = sum(1 for k, v in self._valid_by_key.items() if len(v) > 0)
            consistent = sum(
                1
                for k, cnt in self._invalid_count_by_key.items()
                if cnt >= self.CONSISTENT_THRESHOLD and len(self._valid_by_key[k]) == 0
            )
            return {
                "total_keys": total_keys,
                "inconsistent_keys": inconsistent,
                "consistent_keys": consistent,
                "unknown_keys": max(0, total_keys - inconsistent - consistent),
                "unexplored_ops": len(self.unexplored),
                "valid_ops": len(self.valid_set),
                "invalid_ops": len(self.invalid_set),
                "startup_anomaly_ops": len(self.startup_anomaly_set),
            }
