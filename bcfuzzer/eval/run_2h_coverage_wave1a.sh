#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${BCFUZZER_ROOT}/results/fresh_issta27_eval/coverage_2h"
LOG_DIR="${OUT_DIR}/logs"
mkdir -p "${LOG_DIR}"
BUDGET=7200
SCRIPT="${BCFUZZER_ROOT}/eval/run_fresh_coverage.py"

PIDS=()
launch() {
  local plat=$1 tool=$2 pstart=$3 pend=$4
  echo "[LAUNCH $(date +%H:%M:%S)] ${plat}/${tool} budget=${BUDGET}s ports=${pstart}-${pend}"
  python3 -u "${SCRIPT}" \
    --platform "${plat}" \
    --tool "${tool}" \
    --budget-secs "${BUDGET}" \
    --port-start "${pstart}" \
    --port-end "${pend}" \
    --out-dir "${OUT_DIR}" \
    --seed 42 \
    > "${LOG_DIR}/${plat}_${tool}.log" 2>&1 &
  PIDS+=("$!")
}

# 6 Go-Ethereum tools (ports 14000-19999)
launch geth BCFuzzer         14000 14999
launch geth BCFuzzer_noSched 15000 15999
launch geth ECFuzz           16000 16999
launch geth ConfDiagDetector 17000 17999
launch geth ConfErr          18000 18999
launch geth ConfTest         19000 19999

# 6 ChainMaker tools (ports 20000-25999)
launch chainmaker BCFuzzer         20000 20999
launch chainmaker BCFuzzer_noSched 21000 21999
launch chainmaker ECFuzz           22000 22999
launch chainmaker ConfDiagDetector 23000 23999
launch chainmaker ConfErr          24000 24999
launch chainmaker ConfTest         25000 25999

# Aptos BCFuzzer (ports 42000-43999; 10-val swarm holds on-chain ports exclusively in Wave 1)
launch aptos BCFuzzer 42000 43999

echo "=== Wave 1A launched (${#PIDS[@]} jobs, 7200s = 2h). Waiting for completion... ==="
FAIL=0
for pid in "${PIDS[@]}"; do
  if ! wait "${pid}"; then
    FAIL=$((FAIL + 1))
  fi
done
echo "=== Wave 1A DONE at $(date +%H:%M:%S) (failures=${FAIL}) ==="
exit "${FAIL}"
