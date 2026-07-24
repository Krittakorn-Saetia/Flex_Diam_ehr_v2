#!/usr/bin/env bash
# repeat_exp3.sh — run the Fig 4 sweep REPEATS times (full independent runs,
# each re-calibrating the chain), then average per cell into the final CSV.
# Usage:  REPEATS=5 ./repeat_exp3.sh        (optionally TRIALS=, COST_MODEL=)
set -e
R="${REPEATS:-5}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

reps=()
for i in $(seq 1 "$R"); do
  echo ""
  echo "################ Repeat $i / $R ################"
  OUT="exp3_rep${i}.csv" ./run_exp3.sh | tail -4
  reps+=("exp3_rep${i}.csv")
done

python3 average_csvs.py exp3_post_revocation_update.csv "${reps[@]}"
echo "=== Done. Mean -> exp3_post_revocation_update.csv, stdev -> exp3_post_revocation_update_std.csv ==="
