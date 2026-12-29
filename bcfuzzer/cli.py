#!/usr/bin/env python3
"""BCFuzzer CLI: run multi-scope configuration fuzzing campaigns and inspect platform schemas."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Dict

# Ensure parent repo root & pylibs are on sys.path when invoked directly
_ROOT = str(Path(__file__).resolve().parent.parent)
_PYLIBS = os.environ.get("BCFUZZER_PYLIBS", str(Path(__file__).resolve().parent.parent / "pylibs"))
for _p in (_ROOT, _PYLIBS):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)

from bcfuzzer.adapters.aptos import AptosAdapter
from bcfuzzer.adapters.base import PlatformAdapter
from bcfuzzer.adapters.chainmaker import ChainMakerAdapter
from bcfuzzer.adapters.fisco import FiscoAdapter
from bcfuzzer.adapters.geth import GethAdapter
from bcfuzzer.core.engine import BCFuzzerEngine, FuzzConfig
from bcfuzzer.core.utils import PortAllocator

ADAPTER_MAP = {
    "geth": GethAdapter,
    "fisco": FiscoAdapter,
    "chainmaker": ChainMakerAdapter,
    "aptos": AptosAdapter,
}


def _make_adapter(target: str, port_allocator: PortAllocator) -> PlatformAdapter:
    cls = ADAPTER_MAP[target]
    return cls(port_allocator)


def cmd_run(args: argparse.Namespace) -> int:
    targets = list(ADAPTER_MAP.keys()) if args.target == "all" else [args.target]
    out_root = Path(args.output)
    out_root.mkdir(parents=True, exist_ok=True)
    port_alloc = PortAllocator(args.port_start, args.port_end)

    summaries: Dict[str, dict] = {}
    for tgt in targets:
        adapter = _make_adapter(tgt, port_alloc)
        tgt_out = out_root / tgt
        cfg = FuzzConfig(
            strategy=args.strategy,
            max_iterations=args.max_iterations,
            timeout_secs=args.timeout,
            workers=args.workers,
            exploration_ratio=args.exploration_ratio,
            seed=args.seed,
            output_dir=tgt_out,
            verbose=not args.quiet,
            include_generic_primitives=not args.no_generic,
            profile_filter=args.profiles,
            key_filter=args.keys,
            scope_filter=["single_validator"] if (args.single_scope or args.no_config_gen) else args.scopes,
            disable_mei=args.no_config_gen,
            single_option_only=args.no_config_gen,
        )
        summary = BCFuzzerEngine(adapter, cfg).run()
        summaries[tgt] = {
            "iterations": summary.iterations_executed,
            "duration_secs": summary.duration_secs,
            "unique_findings": summary.unique_findings,
            "admission_counts": summary.admission_counts,
            "mei_stats": summary.mei_stats,
        }
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    pa = PortAllocator()
    targets = list(ADAPTER_MAP.keys()) if args.target == "all" else [args.target]
    for tgt in targets:
        ad = _make_adapter(tgt, pa)
        schema = ad.get_config_schema()
        seeds = ad.get_interaction_corpus()
        print(f"\n=== {tgt.upper()} ===")
        print(f"Profiles ({len(ad.profiles)}): {', '.join(ad.profiles)}")
        print(f"Config Items ({len(schema)}):")
        for it in schema:
            print(f"  - [{it.category.value:11s}][{it.carrier.value:13s}] {it.key} (scopes={[s.value for s in it.allowed_scopes]})")
        print(f"Interaction Seeds ({len(seeds)}):")
        for s in seeds:
            print(f"  - [{s.kind.value:11s}] {s.seed_id}: {s.description}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="bcfuzzer",
        description="BCFuzzer: Inconsistent-Configuration & Multi-Scope Fuzzing Framework for Blockchains",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run fuzzing or systematic campaign on target blockchain(s)")
    p_run.add_argument("--target", choices=["geth", "fisco", "chainmaker", "aptos", "all"], required=True)
    p_run.add_argument("--strategy", choices=["fuzz", "systematic"], default="fuzz")
    p_run.add_argument("--max-iterations", type=int, default=0, help="Max test iterations (0=unlimited/all systematic)")
    p_run.add_argument("--timeout", type=int, default=0, help="Wall-clock budget in seconds (0=unlimited)")
    p_run.add_argument("--workers", type=int, default=1, help="Parallel worker threads")
    p_run.add_argument("--exploration-ratio", type=float, default=0.35, help="Fraction of exploration workers")
    p_run.add_argument("--seed", type=int, default=42)
    p_run.add_argument("--output", default=str(Path(__file__).resolve().parent.parent / "results" / "latest"))
    p_run.add_argument("--port-start", type=int, default=35000)
    p_run.add_argument("--port-end", type=int, default=59000)
    p_run.add_argument("--no-generic", action="store_true", help="Disable generic type-aware boundary primitives")
    p_run.add_argument("--profiles", nargs="*", default=None, help="Restrict to specific deployment profiles")
    p_run.add_argument("--keys", nargs="*", default=None, help="Restrict to specific config item keys")
    p_run.add_argument("--scopes", nargs="*", default=None, help="Restrict to specific deployment scopes")
    p_run.add_argument("--single-scope", action="store_true", help="Ablation mode: restrict strictly to single_validator scope")
    p_run.add_argument("--no-config-gen", action="store_true", help="Ablation mode: disable MEI, multi-scope, and coupled config modeling")
    p_run.add_argument("--quiet", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_list = sub.add_parser("list", help="List platform profiles, typed config schemas, and interaction corpora")
    p_list.add_argument("--target", choices=["geth", "fisco", "chainmaker", "aptos", "all"], default="all")
    p_list.set_defaults(func=cmd_list)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
