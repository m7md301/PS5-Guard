# Brother Eye — on-console EMBER2024-ELF classifier

The guard scores every scanned ELF with a small LightGBM model and writes the
probability as `"ember"` (0..1) on the report's file entries.

## Model

- Data: EMBER2024 ELF split (`joyce8/EMBER2024` on Hugging Face) — 52,000
  labelled training samples (26k malicious / 26k benign), 12,000 test samples.
- Features (263): `size, entropy, is_pe(=0), start_byte[4]` + the normalized
  byte histogram (256). These are the first 263 columns of thrember's
  feature-version-3 vector (general + histogram); the 177 `strings` columns
  (76 regex patterns) are not used, so the extractor fits in C.
- Hard negatives: 43 clean homebrew ELF files from the console (pldmgr payloads,
  PRISM fan/exporter, RecompStore) added as benign with sample weight 5.
- LightGBM: 400 trees, 63 leaves, learning rate 0.05, subsample 0.9,
  colsample 0.9. Test numbers: AUC 0.9907, TPR@1%FPR 87.2%, recall 93.5% at
  FPR 2.6% (threshold 0.9). Homebrew hard negatives score max 0.0141.
- License: EMBER2024 models/data CC? see the dataset card (research use);
  this checkpoint is a derivative trained on EMBER2024 features.

## Files

- `ai/ember_classify.py` — VPS-side scorer (relay hook, `ember` config block).
- `ai/export_model.py` — LightGBM → `ember263.bin` (20-byte node format,
  header `BEYE1`), placed in the guard data dir (e.g. `/data/ps5guard/ember263.bin`).
- `src/ember.c` / `src/ember.h` — C inference (features + tree walk + sigmoid).

## Rebuild

1. Train: same splits as above (`LGBMClassifier(n_estimators=400, num_leaves=63,
   learning_rate=0.05, subsample=0.9, colsample_bytree=0.9)`), fields
   `[size, entropy, is_pe, *start_bytes] + histogram/histogram.sum() +
   sample_weight 5 for the hard negatives → save `ember263_hn.model`.
2. `python3 ai/export_model.py ember263_hn.model build/ember263.bin`
3. `make` (the model is a runtime data file, not embedded in the ELF).


## 696-feature model (v1.4.0)

`src/ember.c` now extracts the full 696-column EMBER prefix (adds byte/entropy
histogram and string stats). The guard prefers `ember696.bin` and falls back to
`ember263.bin`. The 696 model lives in `~/.cache/ps5-guard-ai/ps5_model_run/`;
see `EXPERIMENT-2026-12-31-ps5-corpus.md` for the corpus and metrics.
