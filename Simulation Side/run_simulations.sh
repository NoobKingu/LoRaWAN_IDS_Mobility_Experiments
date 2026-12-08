#!/usr/bin/env bash
# Regenerates the 27 datasets used in thesis (3 attacks x 3 speeds x 3 seeds).
# Usage: bash run_simulations.sh /path/to/ns-3-dev /path/to/output/folder
# important note: project-simulation.cc must already be in the "scratch/"" folder of ns-3-dev.
set -e
NS3_DIR="$1"
OUT_DIR="$(realpath -m "$2")"
mkdir -p "$OUT_DIR"

cd "$NS3_DIR"
./ns3 build
for attack in none replay impersonation; do
  for speed in 0 0.1 1; do
    for run in 1 2 3; do
      ./ns3 run --no-build "project-simulation --speed=$speed --attack=$attack --runId=$run --outDir=$OUT_DIR"
    done
  done
done
echo "Files written: $(ls "$OUT_DIR"/*.csv | wc -l) (expected 54)"