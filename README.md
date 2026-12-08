# LoRaWAN IDS Mobility Experiments

Code and datasets for the honours thesis on how end-device mobility affects rule-based, supervised, and unsupervised Intrusion Detection System (IDS) models for attack detection on LoRaWAN attacks.

## Repository contents

- `Simulation Side/project-simulation.cc`: ns-3 simulation code that generates the received (`rx_*`) and transmitted (`tx_*`) datasets as CSVs.
- `Simulation Side/run_simulations.sh`: runs all 27 simulations used in the thesis.
- `Simulation Side/run_calibration.sh`: packet loss calibration sweep used to choose the simulation area size (Table 4.1 in the thesis).
- `IDS Side/IDS_Experiments_v4.ipynb`: Jupyter notebook containing all IDS experiments, generates tables and figures.
- `IDS Side/requirements.txt`: Python packages (and versions) used in the jupyter notebook.
- `NS3_Datasets/Datasets.zip`: Datasets generated from the 27 simulation runs used in the thesis (3 speeds × 3 attack modes × 3 seeds).

## Environment

- ns-3 code: written and tested on Linux Mint (VM) with **ns-3.48** along with the LoRaWAN module by the University of Padova (version: **0.3.7**).
- IDS code: created and tested on Windows using **Python 3.13.1**.

## Running the IDS experiments (no ns-3 needed)

1. Unzip `NS3_Datasets/Datasets.zip` directly into `NS3_Datasets/` (no intermediate folder). It should then contain 54 files: 27 `rx_*` (used by the IDS) and 27 `tx_*` (used to check the simulation).
2. Install the dependencies: `pip install -r "IDS Side/requirements.txt"`
3. Open `IDS Side/IDS_Experiments_v4.ipynb` and:
   - set `USE_TIMING_SPREAD = False` and Run All (baseline features, writes `results_baseline.csv`);
   - set `USE_TIMING_SPREAD = True` and Run All again (improved features, writes `results_improved.csv`, plus the comparison tables and figures).

Each pass takes about 1–2 minutes. When ran for the thesis, `results_improved.csv` has 432 rows, and the static-trained XGBoost feature importance lists `fcnt_step` 0.575 and `timing_spread` 0.326. If these match up, the results should be identical to the thesis runs.

## Regenerating the datasets with ns-3

1. Install ns-3 with the LoRaWAN module (this checks out the ns-3 release that matches the module), then configure, build and test it:

      ```bash
   git clone https://gitlab.com/nsnam/ns-3-dev.git && cd ns-3-dev
   git clone https://github.com/signetlabdei/lorawan src/lorawan
   (cd src/lorawan && git checkout v0.3.7)
   tag=$(< src/lorawan/NS3-VERSION) && tag=${tag#release } && git checkout $tag -b $tag
   ./ns3 configure --enable-tests --enable-examples --enable-modules lorawan
   ./ns3 build -j6
   ./test.py -s lorawan
   ```

   The `git checkout v0.3.7` line pins the LoRaWAN module to the version used in the thesis; the next line then checks out the matching ns-3 release (ns-3.48). Newer module versions target newer ns-3 releases and may not reproduce the thesis results.

2. Apply the ADR margin change. In `src/lorawan/model/adr-component.cc`, change the line

   ```cpp
   double margin_SNR = m_SNR - req_SNR;
   ```

   to

   ```cpp
   double margin_SNR = m_SNR - req_SNR - 10;
   ```

   This restores the commented-out 10 dB safety margin and is needed to reproduce the thesis results.

3. Copy `Simulation Side/project-simulation.cc` into the `scratch/` folder of ns-3.

4. Run all 27 simulations:

   ```bash
   bash "Simulation Side/run_simulations.sh" /path/to/ns-3-dev /path/to/NS3_Datasets
   ```

   This runs every combination of speed (`0`, `0.1`, `1`), seed (`1`, `2`, `3`) and attack (`none`, `replay`, `impersonation`). All other defaults in the code match the thesis (no other arguments were used). Each run writes `rx_speed<S>_side3000_run<R>_attack-<A>.csv` and the matching `tx_` file, 54 files in total (27 received and 27 transmitted).

To see every argument the simulation accepts, run `./ns3 run "project-simulation --help"` from the ns-3 folder.