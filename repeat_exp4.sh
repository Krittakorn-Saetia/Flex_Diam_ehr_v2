#!/usr/bin/env bash
# repeat_exp4.sh — run the Fig 5 sweep REPEATS times (full independent runs,
# each re-calibrating chain + ZKP), then average per cell into the final CSV.
# Usage:  REPEATS=5 ./repeat_exp4.sh        (optionally TRIALS=, COST_MODEL=)
set -e
R="${REPEATS:-5}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

reps=()
for i in $(seq 1 "$R"); do
  echo ""
  echo "################ Repeat $i / $R ################"
  OUT="exp4_rep${i}.csv" ./run_exp4.sh | tail -4
  reps+=("exp4_rep${i}.csv")
done

python3 average_csvs.py exp4_sharing_latency.csv "${reps[@]}"
echo "=== Done. Mean -> exp4_sharing_latency.csv, stdev -> exp4_sharing_latency_std.csv ==="
