#!/usr/bin/env bash
# Step-schedule runs of the passive selector (latency 50 ms, loss 0/20/0/30/5%).
set -eo pipefail
cd "$(dirname "$0")/phase2_sweep"
mkdir -p results

SCHEDULE="${SCHEDULE:-50:0,50:20,50:0,50:30,50:5}"
SEEDS="${SEEDS:-20261301 20261302 20261303 20261304 20261305}"

for seed in $SEEDS; do
  echo "=== step schedule $SCHEDULE, seed $seed ==="
  SEED=$seed P2_ARMS=adaptive_passive STEP_SCHEDULE=$SCHEDULE NETEM_SEED=on RESET_STATE=run \
    RUNS=30 docker compose up --build --exit-code-from initiator 2>&1 | tee "results/step_log_seed$seed.txt"
  docker compose down
done
echo "done: results in phase2_sweep/results/sweep_step_seed*.csv"
