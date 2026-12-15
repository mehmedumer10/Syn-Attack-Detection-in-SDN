<p align="center"><img src="docs/images/banner.jpg" alt="SYN attack detection in SDN banner" width="100%"></p>

# SYN attack detection in SDN

Detects DDoS flows, including SYN floods, for a software-defined network. An attention-based temporal convolutional network (TCN) is stacked with tree models, and a Ryu controller application shows how the model would sit in the network.

<p align="center"><img src="docs/images/how-it-works.png" alt="How SYN attack detection in SDN works" width="100%"></p>

## Data

[CIC-DDoS2019](https://www.kaggle.com/datasets/mehmedumer0028/cicddos-2019-data): 431,371 flows with 80 features across SYN, MSSQL and other reflection attacks. Boruta with LightGBM selects 9 features. Split 80 / 20 into 117,763 training and 29,441 test flows.

## Results

<p align="center"><img src="docs/images/results.png" alt="SYN attack detection in SDN results" width="100%"></p>

| Model | Test accuracy |
| --- | --- |
| Hybrid (attention TCN + best stacking) | **99.68%** |

Per class: benign precision and recall 1.00; attack precision 1.00, recall 0.99.

## What is in this repository

| File | Purpose |
| --- | --- |
| `cicddos2019_dataset_Code(supermodel).ipynb` | Exploration, Boruta feature selection, TCN and stacking, evaluation |
| `ryu-manager attack_detection_app.py` | Prototype Ryu controller app that scores packets and drops suspected attacks |
| `Hybrid Model (TCN + DWSR).h5` | Trained model |
| `feature_selection_boruta_lightgbm-V2.png` | Feature-selection chart |

## Limits

One lab dataset; traffic from a real network will differ. The Ryu app is a prototype: its feature extraction is a placeholder and the model path must be set before use.

## Author

Muhammad Umer Khan, [Neurals Solutions](https://neuralssolutions.com) · [Kaggle](https://www.kaggle.com/mehmedumer0028)
