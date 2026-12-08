#!/usr/bin/env bash
# Packet loss calibration sweep (Table 4.1 in the thesis). Is performed on no attack runs (calibration was done prior to attack implementation)
# Usage: bash run_calibration.sh /path/to/ns-3-dev
# Output: calibration.txt in the ns-3-dev folder.
set -e
cd "$1"
./ns3 build
for sideLen in 1000 2000 2500 3000; do
  for speed in 0 0.1 0.5 1 2 5; do
    for seed in 1 2 3; do
      ./ns3 run --no-build "project-simulation --sideLength=$sideLen --speed=$speed --runId=$seed" >> calibration.txt
    done
    tail -n 6 calibration.txt | grep -o "loss=[0-9.e-]*" | cut -d= -f2 \
      | awk -v L=$sideLen -v S=$speed '{sum += $1} END {printf "AVERAGE sideLength=%s speed=%s loss=%.2f%%\n\n", L, S, sum/NR}' >> calibration.txt
  done
done