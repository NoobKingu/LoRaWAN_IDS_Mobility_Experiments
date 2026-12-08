** Environment setup **
Mint (VM) was used in creation and testing of ns-3 code. 
Windows was used when creation and testing of the IDS code.

NS3 Version Needed -> ns-3.48
LoRaWAN Module Version Used ->

jupyter notebook tested with Python 3.13.1, install required dependencies by running pip install -r "IDS Side/requirements.txt"

** Folders **
Folder "Simulation Side" contains ns-3 simulator code that can be placed into the ns3-dev/scratch folder and run with supported arguments. Each run creates a received (rx) and transmitted (tx) csv labeled with the speed and other arguments for easy identification.

Folder IDS Side contains jupyter notebook that contains the IDS experiments (require the datasets generated from ns-3 simulation).

Folder NS3_Datasets contains Datasets.zip which contains the datasets generated during experiments, please unzip its contents directly into NS3_Datasets (no intermediate folder). NS3_Datasets should then contain 54 datasets, 27 rx_* (which is needed for IDS) and 27 tx_* (used in testing of simulation).