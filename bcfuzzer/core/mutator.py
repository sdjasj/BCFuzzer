"""Type-Aware Mutation Rules & Mutable Items Model (Paper Sec. 3.1.1 + Optimization 2).

Implements dedicated mutation operators for all five semantic configuration categories:
  - consensus, network, transaction, storage, other
plus domain-general extensions:
  - integer/uint32/uint64/uint256 arithmetic & overflow boundaries
  - optional-key omission (OMIT_KEY)
  - invalid-duration & cross-protocol enum switches
  - cross-node peer-identity cloning, duplicate validator slots, oversized/rotating strings
  - coupled dependency tuples (Paper Sec. 3.1)
"""

from __future__ import annotations

import random
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from bcfuzzer.core.models import (
    ConfigCarrier,
    ConfigCategory,
    ConfigItem,
    MutationOp,
    PlacementScope,
    ValueKind,
)

OMIT_SENTINEL = "__BCF_OMIT_KEY__"


class TypeAwareMutator:
    """Generates type-aware, constraint-respecting mutation candidates for ConfigItems."""

    UINT32_MAX = (1 << 32) - 1
    UINT64_MAX = (1 << 64) - 1
    INT64_MAX = (1 << 63) - 1
    UINT256_MAX = (1 << 256) - 1

    def __init__(self, rng: Optional[random.Random] = None):
        self.rng = rng or random.Random(42)

    def enumerate_candidates(
        self,
        item: ConfigItem,
        profiles: Sequence[str],
        include_generic: bool = True,
    ) -> List[MutationOp]:
        """Enumerate structured, type-aware MutationOps for an item across its eligible profiles & scopes."""
        ops: List[MutationOp] = []
        target_profiles = list(item.profiles) if item.profiles else list(profiles)

        raw_values: List[Tuple[str, Any, Dict[str, Any]]] = []

        # 1. Explicit schema-provided domain/coupled values (respecting item constraints)
        for idx, cand in enumerate(item.candidate_values):
            if isinstance(cand, dict) and "__op__" in cand:
                op_name = str(cand["__op__"])
                val = cand.get("value")
                meta = dict(cand.get("meta", {}))
                raw_values.append((op_name, val, meta))
            else:
                raw_values.append((f"{item.category.value}_domain_{idx}", cand, {}))

        # 2. Optional key omission operator (exposes unsafe fallback defaults)
        if item.allow_omit:
            raw_values.append(("omit_optional_key", OMIT_SENTINEL, {"omit": True}))

        # 3. Generic Type-Aware Mutation Rules (Paper Sec. 3.1.1) when enabled
        if include_generic and item.value_kind != ValueKind.COUPLED:
            raw_values.extend(self._type_aware_primitives(item))

        # Deduplicate while preserving priority ordering
        seen_vals = set()
        deduped: List[Tuple[str, Any, Dict[str, Any]]] = []
        for op_name, val, meta in raw_values:
            key = (op_name, repr(val), repr(sorted(meta.items())))
            if key in seen_vals:
                continue
            seen_vals.add(key)
            deduped.append((op_name, val, meta))

        for prof in target_profiles:
            for scope in item.allowed_scopes:
                for op_name, val, meta in deduped:
                    # Boost schema-curated/boundary values over generic random perturbations
                    is_generic = op_name.startswith("generic_")
                    prio = item.priority - (25 if is_generic else 0)
                    ops.append(
                        MutationOp(
                            op_name=op_name,
                            item_key=item.key,
                            category=item.category,
                            carrier=item.carrier,
                            value=val,
                            scope=scope,
                            profile=prof,
                            priority=prio,
                            meta=meta,
                        )
                    )
        return ops

    def _type_aware_primitives(self, item: ConfigItem) -> List[Tuple[str, Any, Dict[str, Any]]]:
        """Category + ValueKind aware general mutation rules (Paper Sec. 3.1.1)."""
        out: List[Tuple[str, Any, Dict[str, Any]]] = []
        kind = item.value_kind
        cat = item.category
        default = item.default_value

        if kind == ValueKind.BOOL:
            flipped = not bool(default)
            out.append((f"generic_{cat.value}_flip_bool", flipped, {}))
            return out

        if kind == ValueKind.INT:
            boundaries = [0, -1, 1]
            if isinstance(default, int) and default > 1:
                boundaries.extend([max(1, default // 2), default * 2])
            for b in boundaries:
                if b != default:
                    out.append((f"generic_{cat.value}_int_boundary_{b}", b, {}))
            return out

        if kind == ValueKind.UINT32:
            for label, val in [
                ("zero", 0),
                ("one", 1),
                ("max_u32", self.UINT32_MAX),
            ]:
                if val != default:
                    out.append((f"generic_{cat.value}_u32_{label}", val, {}))
            return out

        if kind == ValueKind.UINT64:
            for label, val in [
                ("zero", 0),
                ("one", 1),
                ("pow2_62", 1 << 62),
                ("max_u64", self.UINT64_MAX),
            ]:
                if val != default:
                    out.append((f"generic_{cat.value}_u64_{label}", val, {}))
            return out

        if kind == ValueKind.UINT256:
            for label, val in [
                ("zero", "0x0"),
                ("max_u256", hex(self.UINT256_MAX)),
            ]:
                if val != default:
                    out.append((f"generic_{cat.value}_u256_{label}", val, {}))
            return out

        if kind == ValueKind.DURATION:
            for label, val in [
                ("zero", "0s"),
                ("tiny", "1ms"),
                ("huge", "60000000000s"),
                ("malformed", "not-a-duration"),
            ]:
                if val != default:
                    out.append((f"generic_{cat.value}_dur_{label}", val, {}))
            return out

        if kind == ValueKind.IP_EXT:
            for label, val in [
                ("public_non_special", "extip:198.51.101.1"),
                ("rfc5737_special4", "extip:203.0.113.1"),
                ("loopback", "extip:127.0.0.1"),
            ]:
                out.append((f"generic_net_ip_{label}", val, {}))
            return out

        if kind == ValueKind.STRING:
            if not item.candidate_values:
                out.append((f"generic_{cat.value}_str_empty", "", {}))
                out.append((f"generic_{cat.value}_str_long", "A" * 4096, {}))
            return out

        return out

    def generate_random_unexplored(
        self,
        item: ConfigItem,
        profile: str,
        scope: PlacementScope,
        existing_sigs: set[str],
        pool: Sequence[MutationOp],
    ) -> Optional[MutationOp]:
        """Select or synthesize an unexplored MutationOp for Exploration / P_unexplored."""
        candidates = [
            op
            for op in pool
            if op.item_key == item.key
            and op.profile == profile
            and op.scope == scope
            and op.signature() not in existing_sigs
        ]
        if candidates:
            return self.rng.choice(candidates)

        # Synthesize a fresh perturbed value for numeric/string items if pool exhausted
        if item.value_kind in (ValueKind.INT, ValueKind.UINT32, ValueKind.UINT64):
            val = self.rng.choice([0, 1, 2, 5, 10, 100, 1000, 50000, self.rng.randint(1, 100000)])
            op = MutationOp(
                op_name=f"synth_{item.category.value}_int",
                item_key=item.key,
                category=item.category,
                carrier=item.carrier,
                value=val,
                scope=scope,
                profile=profile,
                priority=10,
            )
            if op.signature() not in existing_sigs:
                return op
        return None
