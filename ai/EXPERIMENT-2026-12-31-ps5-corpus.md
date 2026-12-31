# PS5 ELF corpus + EMBER 696 experiment (2026-12-31)

Goal: test whether a larger PS5 homebrew hard-negative corpus and the full
EMBER feature set (696 used dims: general 7 + byte histogram 256 + byte/entropy
histogram 256 + strings 177) improve Brother Eye over the deployed 263-feature
model.

## Data collected

- Source of truth: `rules/known_good.txt` (498 hashes).
- Candidate release assets enumerated from 45 GitHub repos: 288 assets.
- Downloaded + SHA-256 verified: 274 files -> **253 unique ELF** after dedupe.
  (4 rejected: zftpd arm64 assets are not ELF; 22 MB `ps5-dump-forge` binaries
  included.)
- Repos represented: 39. Manifest: `~/.cache/ps5-guard-ai/ps5_elfs/manifest.jsonl`.
- Vectors: `ps5_vec696.npy` (253 x 696, thrember PEFeatureExtractor).
- EMBER2024: train 52,000 (26k/26k), test 12,000 (6k/6k), challenge.zip ELF
  subset 386 (all malicious). All vectors built with the same 696 layout
  (verified: official `EMBER2024_ELF.model` scores AUC 0.9929 on the test set).
- Challenge file: `joyce8/EMBER2024 challenge.zip` (31 MB, 6,315 samples; 386 ELF).

## Models (LightGBM 400 trees, 63 leaves, lr 0.05, same params as before)

PS5 hard negatives: sample weight 5.

| model | AUC | TPR@1%FPR | challenge@1% | challenge@0.3 | challenge@0.9 | PS5 max | >=0.3 | >=0.9 |
|---|---|---|---|---|---|---|---|---|
| deployed 263 + 43 hn | .99073 | .8720 | .2254 | .5415 | .3808 | .6806 | 2 | 0 |
| 696 base | .99277 | .8857 | .2124 | .6347 | .4793 | .9174 | 9 | 4 |
| 696 + 210 PS5 hn (holdout 43) | .99273 | .8720 | .2021 | .6658 | .4663 | .0129* | 0* | 0* |
| **696 + all 253 PS5 hn** | **.99313** | **.8803** | .2021 | .6269 | .4689 | .0005 | 0 | 0 |
| 263 + 210 PS5 hn | .99034 | .8617 | .2124 | .5622 | .3627 | .5038 | 2 | 0 |
| official EMBER2024 (2568 pad) | .99290 | .9000 | .2539 | .6865 | .4819 | .9132 | 8 | 1 |

\* 43-file holdout only; misleading on its own.

### Repo-grouped 5-fold CV (696 + PS5 hn, honest out-of-fold on all 253)

- max 0.8405, median 0.00009, p95 0.0304
- 8 files >= 0.30, 0 files >= 0.90
- All 8 high scores are the `ps5-webkit-autoloader` installer (8 versions,
  repo `itsPLK`, `webkit-autoloader-installer_*.elf`); every other PS5 file
  is <= 0.064. Training on the full corpus includes that cluster -> max 0.0005.
- Lesson: a new project built like webkit-autoloader can still score high
  out-of-the-box; keep the gate's 0.30 threshold conservative and add
  hard negatives as new projects appear.

## Findings

1. Full 696 features do not lift the i.i.d. EMBER test much (AUC .9928 vs
   .9907) but lift evasive/challenge ELF detection at the gate threshold
   0.3 from 54% (deployed 263) to 63-67% (696) and keep PS5 homebrew
   near-zero (max .0005 in-sample; OOF except one 8-version cluster).
2. The 263-feature model's PS5 false positives are real: 2 files >= 0.3 on
   the 43-file holdout, max 0.68.
3. Hard negatives help PS5 false positives; weight 5 does not hurt test AUC
   materially (.99313 final). Adding all 253 negatives costs ~1 pt TPR@1%FPR
   vs the base 696 (.8803 vs .8857) — acceptable.
4. Official EMBER2024 full model (2568 padded) is already strong on challenge
   (.6865 @ 0.3) but flags 8 PS5 ELFs >= 0.3 (1 >= 0.9) without PS5 training —
   domain adaptation matters more than raw benchmark accuracy.

## Artifacts

- `~/.cache/ps5-guard-ai/ps5_elfs/` — 253 verified ELFs + manifest
- `~/.cache/ps5-guard-ai/ember_elf_{train,test}_696.npy`, `ember_elf_challenge_696.npy`
- `~/.cache/ps5-guard-ai/ps5_model_run/ember696_hn_full.model` (final)
- `~/.cache/ps5-guard-ai/ps5_model_run/metrics_table.json`
- scripts: `ai/collect_corpus.py`, `ai/train_ps5_ember.py`

## Port status (v1.4.0)

- `src/ember.c` now extracts all 696 features in C (byteentropy + strings
  with the 77 thrember regex counts); parity vs Python `thrember` is < 1e-4
  probability (max 5e-5) and 75 host tests pass.
- The guard prefers `ember696.bin`, falls back to `ember263.bin`.
- A 519-feature ablation (general+hist+byteentropy, no strings) was much
  worse on evasive ELF (AUC .9898, challenge@0.30 .549) — strings matter.
- Console: the 253-ELF corpus scan and 10,210-file boot scan complete with
  the 696 model (60.3 s vs 53.3 s with 263); binary/model installed in the
  autoload slot, active after the next reboot.
- Remaining big wins: hash reputation lookup (VT/MalwareBazaar), YARA rules,
  binary diff, LLM triage.
