Folder "Simulation Side" contains ns-3 simulator code that can be placed into the ns3-dev/scratch folder and run with supported arguments. Each run creates a received (rx) and transmitted (tx) csv labeled with the speed and other arguments for easy identification.

Folder IDS Side contains jupyter notebook that contains the IDS experiments (require the datasets generated from ns-3 simulation).

Currently the code is specific to my setup and use case, I will provide more instructions and bash scripts that can be used to easily run the code.

More details will be added shortly on how to run code files.

IMPORTANT NOTES:
The LoRaWAN module by the University of Padova is required to run the ns-3 simulation.
The line double "margin_SNR = m_SNR - req_SNR;" in adr-component.cc should be changed to "double margin_SNR = m_SNR - req_SNR - 10;" (The commented out 10 dB safety margin should be added back in to replicate results of thesis)
