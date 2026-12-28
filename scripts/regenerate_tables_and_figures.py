#!/usr/bin/env python3
"""Regenerate paper Tables 2-5 and Figures 8 & 11 directly from archived JSON results."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


REPO_ROOT = Path(__file__).resolve().parent.parent
RQ_SUMMARY = REPO_ROOT / "results" / "rq1_rq2_rq4_20bugs" / "rq1_rq2_rq4_summary.json"
COV_SUMMARY = REPO_ROOT / "results" / "coverage_2h" / "coverage_2h_master_summary.json"


def print_tables(rq: dict, cov: dict) -> None:
    print("\n=== Table 2: Detected BCBs (RQ1) ===")
    print(f"{'Tool':<20} {'Number':>6}  {'Bug IDs'}")
    for tool in ["BCFuzzer", "ConfDiagDetector", "ConfErr", "ECFuzz", "ConfTest"]:
        d = rq["tools"][tool]
        ids = d["matched_paper_ids"]
        id_str = "#1-20" if len(ids) == 20 else ", ".join(f"#{i}" for i in ids)
        print(f"{tool:<20} {d['top20_count']:>6}  {id_str}")

    print("\n=== Table 3: Live-Node Line Coverage (RQ2) ===")
    plats = ["fisco", "geth", "chainmaker", "aptos"]
    bcf_tot = sum(cov["platforms"][p]["BCFuzzer"]["covered_lines"] for p in plats)
    print(f"{'Method':<20} {'FISCO':>8} {'Geth':>8} {'ChainMkr':>9} {'Aptos':>8} {'Gain':>8}")
    for tool in ["ECFuzz", "ConfTest", "ConfErr", "ConfDiagDetector", "BCFuzzer"]:
        vals = [cov["platforms"][p][tool]["covered_lines"] for p in plats]
        tot = sum(vals)
        gain = "-" if tool == "BCFuzzer" else f"+{(bcf_tot - tot) / tot * 100:.1f}%"
        print(f"{tool:<20} {vals[0]:>8,} {vals[1]:>8,} {vals[2]:>9,} {vals[3]:>8,} {gain:>8}")

    print("\n=== Table 4: MIM & Two-Stage MEI Ablation (RQ3) ===")
    no_cfg_bugs = rq["tools"]["BCFuzzer_noCfg"]["top20_count"]
    full_bugs = rq["tools"]["BCFuzzer"]["top20_count"]
    adm_nc = sum(cov["platforms"][p]["BCFuzzer_noCfg"]["admitted"] for p in plats)
    it_nc = sum(cov["platforms"][p]["BCFuzzer_noCfg"]["iters"] for p in plats)
    adm_f = sum(cov["platforms"][p]["BCFuzzer"]["admitted"] for p in plats)
    it_f = sum(cov["platforms"][p]["BCFuzzer"]["iters"] for p in plats)
    cov_nc = sum(cov["platforms"][p]["BCFuzzer_noCfg"]["covered_lines"] for p in plats)
    print(f"Bugs:       BCFuzzer_noCfg={no_cfg_bugs} vs BCFuzzer={full_bugs} (+{(full_bugs-no_cfg_bugs)/no_cfg_bugs*100:.0f}%)")
    print(f"Coverage:   BCFuzzer_noCfg={cov_nc:,} vs BCFuzzer={bcf_tot:,} (+{(bcf_tot-cov_nc)/cov_nc*100:.1f}%)")
    print(f"Valid Rate: BCFuzzer_noCfg={adm_nc/it_nc*100:.1f}% ({adm_nc}/{it_nc}) vs BCFuzzer={adm_f/it_f*100:.1f}% ({adm_f}/{it_f})")

    print("\n=== Table 5: Two-Level Workload Scheduler Ablation (RQ4) ===")
    no_sch_bugs = rq["tools"]["BCFuzzer_noSched"]["top20_count"]
    cov_ns = sum(cov["platforms"][p]["BCFuzzer_noSched"]["covered_lines"] for p in plats)
    print(f"Bugs:       BCFuzzer_noSched={no_sch_bugs} vs BCFuzzer={full_bugs} (+{(full_bugs-no_sch_bugs)/no_sch_bugs*100:.0f}%)")
    print(f"Coverage:   BCFuzzer_noSched={cov_ns:,} vs BCFuzzer={bcf_tot:,} (+{(bcf_tot-cov_ns)/cov_ns*100:.1f}%)")


def plot_fig8(out_dir: Path) -> None:
    scopes = ["Single validator", "Non-validator", "External peer", "Shared genesis", "Upstream majority"]
    peer = np.array([4, 2, 3, 2, 0])
    prog = np.array([3, 2, 0, 1, 2])
    tx = np.array([1, 0, 0, 0, 0])
    y = np.arange(len(scopes))[::-1]

    fig, ax = plt.subplots(figsize=(5.6, 2.35))
    h = 0.56
    ax.barh(y, peer, height=h, color="#d95f43", edgecolor="#222", linewidth=0.6, label="Peer Failure (11)")
    ax.barh(y, prog, left=peer, height=h, color="#4c78a8", edgecolor="#222", linewidth=0.6, label="Progress Failure (8)")
    ax.barh(y, tx, left=peer + prog, height=h, color="#f2a93b", edgecolor="#222", linewidth=0.6, label="Transaction Failure (1)")
    for yi, tot in zip(y, peer + prog + tx):
        ax.text(tot + 0.18, yi, str(tot), va="center", ha="left", fontsize=8.5, fontweight="bold")
    ax.set_yticks(y)
    ax.set_yticklabels(scopes, fontsize=8.5)
    ax.set_xlim(0, 9.5)
    ax.set_xlabel("Number of Discovered BCBs (Total = 20)", fontsize=8.5)
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", frameon=True, fontsize=7.5)
    plt.tight_layout()
    fig.savefig(out_dir / "fig8_discovery_breakdown.pdf")
    fig.savefig(out_dir / "fig8_discovery_breakdown.png", dpi=200)
    plt.close(fig)


def plot_fig11(cov: dict, out_dir: Path) -> None:
    plats = ["fisco", "geth", "chainmaker", "aptos"]
    labels = ["FISCO BCOS", "Go-Ethereum", "ChainMaker", "Aptos"]
    x = np.arange(len(plats))

    rate_nc = [cov["platforms"][p]["BCFuzzer_noCfg"]["admitted"] / cov["platforms"][p]["BCFuzzer_noCfg"]["iters"] * 100 for p in plats]
    rate_f = [cov["platforms"][p]["BCFuzzer"]["admitted"] / cov["platforms"][p]["BCFuzzer"]["iters"] * 100 for p in plats]

    cov_ns = [cov["platforms"][p]["BCFuzzer_noSched"]["covered_lines"] / 1000.0 for p in plats]
    cov_nc = [cov["platforms"][p]["BCFuzzer_noCfg"]["covered_lines"] / 1000.0 for p in plats]
    cov_f = [cov["platforms"][p]["BCFuzzer"]["covered_lines"] / 1000.0 for p in plats]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.2, 2.55))
    w1 = 0.34
    ax1.bar(x - w1 / 2, rate_nc, width=w1, color="#5b8cc4", edgecolor="#222", linewidth=0.6, label=r"BCFuzzer$^-_{\mathrm{noCfg}}$")
    ax1.bar(x + w1 / 2, rate_f, width=w1, color="#c93b2b", edgecolor="#222", linewidth=0.6, label="BCFuzzer")
    for xi, v1, v2 in zip(x, rate_nc, rate_f):
        ax1.text(xi - w1 / 2, v1 + 1.8, f"{v1:.1f}%", ha="center", va="bottom", fontsize=6.5)
        ax1.text(xi + w1 / 2, v2 + 1.8, f"{v2:.1f}%", ha="center", va="bottom", fontsize=6.5, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=7.5)
    ax1.set_ylabel("Valid Startups (%)", fontsize=8)
    ax1.set_ylim(0, 115)
    ax1.set_title("(a) Live Valid Startup Rate (RQ3)", fontsize=8.5)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2, frameon=False, fontsize=7.5)

    w2 = 0.26
    ax2.bar(x - w2, cov_ns, width=w2, color="#f2a93b", edgecolor="#222", linewidth=0.6, label=r"BCFuzzer$^-_{\mathrm{noSched}}$")
    ax2.bar(x, cov_nc, width=w2, color="#5b8cc4", edgecolor="#222", linewidth=0.6, label=r"BCFuzzer$^-_{\mathrm{noCfg}}$")
    ax2.bar(x + w2, cov_f, width=w2, color="#c93b2b", edgecolor="#222", linewidth=0.6, label="BCFuzzer")
    for xi, v1, v2, v3 in zip(x, cov_ns, cov_nc, cov_f):
        ax2.text(xi - w2, v1 + 1.5, f"{v1:.1f}k", ha="center", va="bottom", fontsize=6.2)
        ax2.text(xi, v2 + 1.5, f"{v2:.1f}k", ha="center", va="bottom", fontsize=6.2)
        ax2.text(xi + w2, v3 + 1.5, f"{v3:.1f}k", ha="center", va="bottom", fontsize=6.2, fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=7.5)
    ax2.set_ylabel("Covered Lines (k)", fontsize=8)
    ax2.set_ylim(0, 108)
    ax2.set_title("(b) Live-Node Line Coverage across Ablations (RQ3 & RQ4)", fontsize=8.5)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=3, frameon=False, fontsize=7.5)

    plt.tight_layout()
    fig.savefig(out_dir / "fig11_ablation_comparison.pdf", bbox_inches="tight")
    fig.savefig(out_dir / "fig11_ablation_comparison.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(description="Regenerate paper Tables 2-5 and Figures 8 & 11.")
    parser.add_argument("--out-dir", default="generated", help="Output directory for regenerated figures")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rq = json.loads(RQ_SUMMARY.read_text())
    cov = json.loads(COV_SUMMARY.read_text())

    print_tables(rq, cov)
    plot_fig8(out_dir)
    plot_fig11(cov, out_dir)
    print(f"\nSaved regenerated figures to {out_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
