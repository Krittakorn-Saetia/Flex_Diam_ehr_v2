#!/usr/bin/env bash
# repeat_fig3.sh — run the Fig 3 (user revocation overhead) sweep REPEATS times
# as full independent runs (each re-calibrates the chain, re-measures the crypto
# units, and re-runs the real RevokeBatch transactions), then average per cell.
# Usage:  REPEATS=10 ./repeat_fig3.sh        (PILOT=1 for a quick shape check)
set -eo pipefail
R="${REPEATS:-10}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

reps=()
for i in $(seq 1 "$R"); do
  echo ""
  echo "################ Fig 3 — repeat $i / $R ################"
  OUT="exp_fig3_rep${i}.csv" ./run_fig3.sh | tail -3
  reps+=("exp_fig3_rep${i}.csv")
done

python3 average_csvs.py exp_fig3_revocation_overhead.csv "${reps[@]}"
echo "=== Fig 3 done: mean -> exp_fig3_revocation_overhead.csv (+ _std.csv) ==="
