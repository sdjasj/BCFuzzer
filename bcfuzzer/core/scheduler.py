"""Two-Level Type-Aware Configuration Scheduler — Paper Sec. 3.2 + Optimization 4.

Outer Policy (over bounded placements C):
  - Exploration workers: sample from UnexploredSet (prioritizing high-value/untested items) to
    discover valid values V_i and identify consistent items via MEI.
  - Fuzzing workers: sample base configurations from ConfigFilePool, select inconsistent items
    weighted by |V_i|, mutate to unexplored values with exact paper probability
    P_unexplored(i) = 1 / (|V_i| + 1), otherwise combine known valid values; re-pool admitted configs.
  - Supports both 'fuzz' (stochastic exploration+fuzzing) and 'systematic' (deterministic priority
    sweep through all schema mutations + compatible interactions, still updating MEI & ConfigFilePool).

Inner Policy (over interaction corpus D = T U M U L):
  - Tracks exec_counts[(placement_hash, seed_id)].
  - Filters compatible interaction seeds by profile, scope, and required tags.
  - Selects the least-tested seed with Type-Guided Affinity Scoring (Optimization 4) between the
    mutated item's ConfigCategory and the seed's category_affinities.
"""

from __future__ import annotations

import random
import threading
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Tuple

from bcfuzzer.core.mei import MutationEligibilityIdentifier
from bcfuzzer.core.models import (
    AdmissionStatus,
    ConfigPlacement,
    InteractionSeed,
    MutationOp,
    PlacementScope,
)


class TypeAwareScheduler:
    """Two-level outer (placement) + inner (interaction) scheduler."""

    def __init__(
        self,
        platform: str,
        mei: MutationEligibilityIdentifier,
        interactions: Sequence[InteractionSeed],
        profiles: Sequence[str],
        max_controlled_nodes: int = 1,
        strategy: str = "fuzz",
        rng: Optional[random.Random] = None,
    ):
        self.platform = platform
        self.mei = mei
        self.interactions = list(interactions)
        self.profiles = list(profiles)
        self.max_controlled_nodes = max(1, max_controlled_nodes)
        self.strategy = strategy  # "fuzz" or "systematic"
        self.rng = rng or random.Random(1337)
        self._lock = threading.Lock()

        # Config File Pool (Paper Sec. 3.2): initialized with unmodified baseline per profile
        self.config_pool: List[ConfigPlacement] = [
            ConfigPlacement(
                platform=platform,
                profile=prof,
                scope=PlacementScope.SINGLE_VALIDATOR,
                mutations=[],
                controlled_nodes=[0],
            )
            for prof in self.profiles
        ]
        self._pooled_hashes: set[str] = {p.placement_hash() for p in self.config_pool}

        # Inner Policy state: execution counts per (placement_hash, seed_id)
        self._pair_counts: Dict[Tuple[str, str], int] = defaultdict(int)
        self._tested_ops_systematic: set[str] = set()

        # Pre-sorted deterministic queue for systematic mode
        all_ops = list(self.mei.unexplored.values())
        all_ops.sort(key=lambda op: (-op.priority, op.profile, op.item_key, op.op_name))
        self._systematic_queue: List[MutationOp] = all_ops

    def next_task(self, worker_role: str = "exploration") -> Optional[Tuple[ConfigPlacement, InteractionSeed]]:
        """Produce the next test tau = <c, d> for an idle exploration or fuzzing worker."""
        with self._lock:
            if self.strategy == "systematic":
                return self._next_systematic_task()
            if worker_role == "fuzzing":
                placement = self._outer_fuzzing_placement()
            else:
                placement = self._outer_exploration_placement()
            if placement is None:
                return None
            seed = self._inner_select_interaction(placement)
            if seed is None:
                return None
            self._pair_counts[(placement.placement_hash(), seed.seed_id)] += 1
            return placement, seed

    def _next_systematic_task(self) -> Optional[Tuple[ConfigPlacement, InteractionSeed]]:
        """Systematic mode: execute each prioritized schema mutation with its top-affinity seed(s)."""
        while self._systematic_queue:
            op = self._systematic_queue.pop(0)
            if self.mei.is_invalid_op(op) or op.signature() in self._tested_ops_systematic:
                continue
            self._tested_ops_systematic.add(op.signature())
            placement = self._build_placement([op])
            seed = self._inner_select_interaction(placement)
            if seed is None:
                continue
            self._pair_counts[(placement.placement_hash(), seed.seed_id)] += 1
            return placement, seed
        return None

    def _build_placement(self, mutations: List[MutationOp]) -> ConfigPlacement:
        assert mutations, "Placement must contain at least one mutation"
        lead = mutations[-1]
        # Determine controlled node indices respecting deployment bound k
        if lead.scope == PlacementScope.SHARED_GENESIS:
            controlled = [0]
        elif lead.scope == PlacementScope.SUBSET_SPLIT:
            controlled = [0, 1]
        else:
            controlled = [0]
        extra = {}
        for m in mutations:
            if m.meta:
                extra.update(m.meta)
        return ConfigPlacement(
            platform=self.platform,
            profile=lead.profile,
            scope=lead.scope,
            mutations=list(mutations),
            controlled_nodes=controlled,
            extra_options=extra,
        )

    def _outer_exploration_placement(self) -> Optional[ConfigPlacement]:
        """Outer Exploration Phase (Paper Sec. 3.2): explore UnexploredSet to expand V_i."""
        unexplored = self.mei.get_unexplored_ops(exclude_consistent=True)
        if not unexplored:
            # Fallback to fuzzing combinations once UnexploredSet is exhausted
            return self._outer_fuzzing_placement()
        # Bias slightly toward higher-priority unexplored items while keeping randomness
        unexplored.sort(key=lambda o: -o.priority)
        window = unexplored[: max(5, len(unexplored) // 3)]
        chosen = self.rng.choice(window)
        return self._build_placement([chosen])

    def _outer_fuzzing_placement(self) -> Optional[ConfigPlacement]:
        """Outer Fuzzing Phase (Paper Sec. 3.2):
        1. Select a configuration from ConfigFilePool.
        2. Choose an inconsistent item weighted by |V_i|.
        3. With probability P_unexplored(i) = 1/(|V_i|+1), mutate to unexplored value;
           otherwise mutate to a known valid value in V_i.
        """
        inconsistent = self.mei.inconsistent_keys()
        if not inconsistent:
            return self._outer_exploration_placement()

        # Weight items by |V_i| (Paper Sec. 3.2: "Items with more valid values are given higher selection probability")
        weights = [max(1, self.mei.valid_count(k)) for k in inconsistent]
        chosen_key = self.rng.choices(inconsistent, weights=weights, k=1)[0]

        p_unexp = self.mei.p_unexplored(chosen_key)
        chosen_op: Optional[MutationOp] = None
        if self.rng.random() < p_unexp:
            unexp = self.mei.get_unexplored_ops(item_key=chosen_key, exclude_consistent=False)
            if unexp:
                chosen_op = self.rng.choice(unexp)

        if chosen_op is None:
            valid_ops = self.mei.get_valid_ops(item_key=chosen_key)
            if not valid_ops:
                return self._outer_exploration_placement()
            chosen_op = self.rng.choice(valid_ops)

        # Pick a compatible base placement from ConfigFilePool (same profile & scope)
        compat_pool = [
            p
            for p in self.config_pool
            if p.profile == chosen_op.profile
            and (not p.mutations or p.scope == chosen_op.scope)
            and len(p.mutations) < 3
        ]
        if compat_pool and self.rng.random() < 0.6:
            base = self.rng.choice(compat_pool)
            merged = [m for m in base.mutations if m.item_key != chosen_op.item_key]
            merged.append(chosen_op)
            return self._build_placement(merged)
        return self._build_placement([chosen_op])

    def _inner_select_interaction(self, placement: ConfigPlacement) -> Optional[InteractionSeed]:
        """Inner Policy (Paper Sec. 3.2 + Optimization 4 Type-Guided Affinity Pairing)."""
        phash = placement.placement_hash()
        placement_tags = set()
        for m in placement.mutations:
            for t in m.meta.get("tags", []):
                placement_tags.add(t)
        preferred_seed = placement.extra_options.get("preferred_seed")

        compatible: List[Tuple[float, int, InteractionSeed]] = []
        for seed in self.interactions:
            if seed.profiles and placement.profile not in seed.profiles:
                continue
            if seed.scopes and placement.scope not in seed.scopes:
                continue
            if seed.required_tags and not set(seed.required_tags).issubset(placement_tags):
                continue

            exec_cnt = self._pair_counts[(phash, seed.seed_id)]
            # Type-affinity score: match mutated item's semantic category with seed affinities
            affinity = 1.0 if placement.primary_category in seed.category_affinities else 0.2
            if preferred_seed and seed.seed_id == preferred_seed:
                affinity += 5.0
            if seed.required_tags and set(seed.required_tags).issubset(placement_tags):
                affinity += 2.0

            # Lower tuple sorts first: prioritize least-tested, then highest affinity, then random tie-break
            compatible.append((exec_cnt, -affinity, seed))

        if not compatible:
            return None
        # Random tie-breaking among equal (exec_cnt, -affinity)
        self.rng.shuffle(compatible)
        compatible.sort(key=lambda x: (x[0], x[1]))
        return compatible[0][2]

    def record_result(
        self,
        placement: ConfigPlacement,
        admission: AdmissionStatus,
    ) -> None:
        """Separate admission feedback (updates MEI + ConfigFilePool) from Oracle feedback."""
        self.mei.record_admission(placement.mutations, admission)
        if admission == AdmissionStatus.ADMITTED:
            with self._lock:
                phash = placement.placement_hash()
                if phash not in self._pooled_hashes and len(self.config_pool) < 512:
                    self._pooled_hashes.add(phash)
                    self.config_pool.append(placement)

    def remaining_systematic(self) -> int:
        with self._lock:
            return len(self._systematic_queue)
