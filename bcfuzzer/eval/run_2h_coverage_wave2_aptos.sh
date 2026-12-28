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

# 5 remaining Aptos tools (disjoint dynamic ports; quorum lock serializes 10-val quorum safely)
launch aptos BCFuzzer_noSched 14000 15999
launch aptos ECFuzz           16000 17999
launch aptos ConfDiagDetector 18000 19999
launch aptos ConfErr          20000 21999
launch aptos ConfTest         22000 23999

echo "=== Wave 2 (Aptos 5 tools, 7200s = 2h) launched. Waiting... ==="
FAIL=0
for pid in "${PIDS[@]}"; do
  if ! wait "${pid}"; then
    FAIL=$((FAIL + 1))
  fi
done
echo "=== Wave 2 DONE at $(date +%H:%M:%S) (failures=${FAIL}) ==="
exit "${FAIL}"
