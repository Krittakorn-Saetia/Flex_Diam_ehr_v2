#!/usr/bin/env bash
# repeat_fig2.sh — run the Fig 2 (authorization throughput) sweep REPEATS times
# as full independent runs (each re-calibrates the chain, re-measures every
# crypto unit, and re-runs the native batch verifier), then average per cell.
# Usage:  REPEATS=10 ./repeat_fig2.sh        (PILOT=1 for a quick shape check)
set -eo pipefail
R="${REPEATS:-10}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

reps=()
for i in $(seq 1 "$R"); do
  echo ""
  echo "################ Fig 2 — repeat $i / $R ################"
  OUT="exp_fig2_rep${i}.csv" ./run_fig2.sh | tail -3
  reps+=("exp_fig2_rep${i}.csv")
done

python3 average_csvs.py exp_fig2_authz_throughput.csv "${reps[@]}"
echo "=== Fig 2 done: mean -> exp_fig2_authz_throughput.csv (+ _std.csv) ==="
