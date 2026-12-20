#!/usr/bin/env bash
# Independent repeats of the final Phase 2 policy. Usage: ./run_replicates.sh [--with-1024]
set -eo pipefail
cd "$(dirname "$0")/phase2_sweep"
mkdir -p results

ARMS="adaptive_passive,static_ML-KEM-512,static_ML-KEM-768"
if [ "${1:-}" = "--with-1024" ]; then
  ARMS="$ARMS,adaptive_passive_k3,static_ML-KEM-1024"
fi
SEEDS="${SEEDS:-20261212 20261213}"

for seed in $SEEDS; do
  echo "=== Phase 2 repeat, seed $seed, arms $ARMS ==="
  SEED=$seed P2_ARMS=$ARMS CONDITION_ORDER=random NETEM_SEED=on RESET_STATE=run \
    docker compose up --build --exit-code-from initiator 2>&1 | tee "results/phase2_log_seed$seed.txt"
  docker compose down
done
echo "done: results in phase2_sweep/results/"
