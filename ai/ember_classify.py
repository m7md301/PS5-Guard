#!/usr/bin/env python3
"""EMBER2024 ELF malware classifier (LightGBM checkpoint from the EMBER2024 paper).

Usage:  ember_classify.py FILE [FILE ...]
Output: one JSON object per line: {"file": "<basename>", "p": 0.0001}

The checkpoint is trained on the ELF subset of EMBER2024 (26k train / 6k test).
Features come from thrember's feature-version-3 extractor (general file info,
byte histogram, byte/entropy histogram, string statistics — 696 used dims, the
rest of the 2568-wide vector is zero for non-PE files). No file is executed.

The heavy imports happen only when this script is called: the relay starts it
once per new-findings event and lets it exit (no resident model).
"""

import json
import os
import sys

MODEL = os.environ.get("EMBER_MODEL", os.path.expanduser("~/.cache/ps5-guard-ai/EMBER2024_ELF.model"))


def main(paths):
    import lightgbm as lgb
    import numpy as np
    from thrember.features import PEFeatureExtractor

    booster = lgb.Booster(model_file=MODEL)
    ext = PEFeatureExtractor()
    for path in paths:
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            vec = np.asarray(ext.feature_vector(data), dtype=np.float32).reshape(1, -1)
            prob = float(booster.predict(vec)[0])
        except Exception as exc:  # noqa: BLE001 - skip a file, keep the batch
            print(json.dumps({"file": os.path.basename(path), "error": str(exc)[:120]}))
            continue
        print(json.dumps({"file": os.path.basename(path), "p": round(prob, 6)}))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__.strip())
        raise SystemExit(2)
    main(sys.argv[1:])
