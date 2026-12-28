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

# 6 FISCO BCOS tools (ports 26000-31999, strictly below Linux ephemeral range 32768)
launch fisco BCFuzzer         26000 26999
launch fisco BCFuzzer_noSched 27000 27999
launch fisco ECFuzz           28000 28999
launch fisco ConfDiagDetector 29000 29999
launch fisco ConfErr          30000 30999
launch fisco ConfTest         31000 31999

echo "=== Wave 1B (FISCO 6 tools, 7200s = 2h) launched. Waiting... ==="
FAIL=0
for pid in "${PIDS[@]}"; do
  if ! wait "${pid}"; then
    FAIL=$((FAIL + 1))
  fi
done
echo "=== Wave 1B DONE at $(date +%H:%M:%S) (failures=${FAIL}) ==="
exit "${FAIL}"
