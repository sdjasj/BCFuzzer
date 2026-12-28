# Artifact Evaluation Guide

This guide describes how to validate the BCFuzzer artifact, inspect the archived evidence for all 20 confirmed and fixed BCBs, regenerate Tables 2-5 and Figures 8 and 11, and run live campaigns.

## 1. Functional Sanity Checks (< 1 minute)

Run the core unit tests and inspect the four platform schemas and interaction corpora:

```bash
python3 -m unittest discover -s bcfuzzer/tests -v
python3 bcfuzzer/cli.py list --target all
```

Expected result: all 4 unit tests pass in < 1 second, and `cli.py list` prints deployment profiles, typed configuration items, and interaction seeds for `geth`, `fisco`, `chainmaker`, and `aptos`.

## 2. Regenerating Paper Tables and Figures (< 1 minute)

All quantitative tables (Tables 2, 3, 4, and 5) and data plots (Figure 8 deployment-scope breakdown and Figure 11 component ablation comparison) can be regenerated directly from the archived JSON files under `results/`:

```bash
python3 scripts/regenerate_tables_and_figures.py --out-dir generated
```

This command prints the Markdown tables matching Tables 2-5 in the paper and writes vector PDFs and PNGs into `generated/`:
- `generated/fig8_discovery_breakdown.pdf` / `.png`
- `generated/fig11_ablation_comparison.pdf` / `.png`

## 3. Inspecting Archived Bug Evidence (RQ1)

Every one of the 20 confirmed and fixed BCBs listed in Table 1 has archived findings, raw node logs, `/proc` telemetry traces, and single-variable control records under `results/rq1_rq2_rq4_20bugs/BCFuzzer/`:
- Summary index: [bugs/BUG_CATALOG.md](../bugs/BUG_CATALOG.md)
- Machine-readable summary: `results/rq1_rq2_rq4_20bugs/rq1_rq2_rq4_summary.json`
- Per-platform reports and raw logs:
  - `results/rq1_rq2_rq4_20bugs/BCFuzzer/chainmaker/`
  - `results/rq1_rq2_rq4_20bugs/BCFuzzer/fisco/`
  - `results/rq1_rq2_rq4_20bugs/BCFuzzer/geth/`
  - `results/rq1_rq2_rq4_20bugs/BCFuzzer/aptos/`

## 4. Reproducing Live Experiments on Unmodified Binaries (RQ1-RQ4)

After building or pointing to the four unmodified target binaries per [ENVIRONMENT.md](ENVIRONMENT.md):

```bash
# Run stochastic multi-scope fuzzing on a target platform (geth | fisco | chainmaker | aptos | all)
python3 bcfuzzer/cli.py run --target geth --strategy fuzz --max-iterations 30 --workers 2

# Run RQ1/RQ3/RQ4 comparison against ECFuzz, ConfDiagDetector, ConfErr, ConfTest, and ablations
python3 bcfuzzer/eval/run_fresh_rq1_rq2_rq4.py

# Run RQ3 MEI admission-pruning ablation
python3 bcfuzzer/eval/run_fresh_rq3_mei.py

# Run equal-budget 2-hour live-node line coverage evaluation (requires instrumented binaries)
python3 bcfuzzer/eval/run_fresh_coverage.py --budget-secs 7200 --out-dir results/coverage_2h_rerun
```
