# Generalized Mechanism Ranker Model Card (`generalized_ml_v2_20261213`)

- **Primary Artifact Model:** `L2LogisticRegression` (with `L2LogisticRegression` & `TemporalCNN1D` trained comparators and healthy-only `IsolationForest`)
- **Feature Schema:** `generalized_v2` (97 leak-free numerical signals; zero entity IDs, labels, or post-cutoff timestamps)
- **Dataset Provenance:** `SIMULATED_BENCHMARK_COHORT_V2` (`480` grouped episodes: `288` train / `96` val_calibration / `96` blind_test, seed `42`). External RCAEval archive status: `RCAEVAL_OFFLINE_NOT_PRESENT` (zero fabricated external results).
- **Anti-Leakage Audit:** `run_shortcut_audit` PASSED (`shortcut_accuracy = 0.0704 <= 0.50`).
- **Blind Test Performance (`macro_f1` / `accuracy`):**
  - `WorstSymptomBaseline`: `0.0636` / `0.6953`
  - `MedianMAD_BARO`: `0.0676` / `0.4427`
  - `L2LogisticRegression`: `1.0` / `1.0` (`C=0.1`)
  - `HistGradientBoosting`: `1.0` / `1.0`
  - `TemporalCNN1D` (cuda, `19184` params, `27.898` MB VRAM): `0.9482` / `0.9844`
- **Multimodal Ablation (Blind Test):** GBDT Full `1.0` vs Metrics-Only `0.4322`
- **Calibration (`val_calibration` -> `blind_test`):** Raw ECE `0.076982` / Brier `0.010727` -> Calibrated ECE `0.077144` / Brier `0.01073` (`accepted=False`)
- **Artifact SHA-256:** `c2876356efc9e121a5d137ed460d983b752b66aa5b49de6da0fe101bcd2ab124`
