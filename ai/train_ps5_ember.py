#!/usr/bin/env python3
"""Train/evaluate EMBER2024 ELF models with PS5 homebrew hard negatives."""
import json, hashlib, time
from pathlib import Path
import numpy as np
import lightgbm as lgb
from sklearn.metrics import roc_auc_score, roc_curve

CACHE = Path("/home/admin/.cache/ps5-guard-ai")
OUT = CACHE / "ps5_model_run"
OUT.mkdir(exist_ok=True)

Xtr = np.load(CACHE / "ember_elf_train_696.npy")
ytr = np.load(CACHE / "ember_elf_train_y.npy")
Xte = np.load(CACHE / "ember_elf_test_696.npy")
yte = np.load(CACHE / "ember_elf_test_y.npy")
Xch = np.load(CACHE / "ember_elf_challenge_696.npy")
Xp = np.load(CACHE / "ps5_vec696.npy")
meta = json.load(open(CACHE / "ps5_vec696.meta.json"))
print("ps5", Xp.shape, "repos", len({m.get("repo") for m in meta}), flush=True)

repos = sorted({m.get("repo") or "?" for m in meta})
holdout = {r for r in repos if int(hashlib.sha256(r.encode()).hexdigest()[:8], 16) % 5 == 0}
if len(holdout) < 3:
    holdout = set(repos[:max(1, len(repos) // 5)])
idx_tr, idx_ho = [], []
for i, m in enumerate(meta):
    (idx_ho if (m.get("repo") or "?") in holdout else idx_tr).append(i)
Xp_tr, Xp_ho = Xp[idx_tr], Xp[idx_ho]
print("PS5 train/holdout:", len(idx_tr), len(idx_ho), "holdout repos", len(holdout), flush=True)

params = dict(n_estimators=400, num_leaves=63, learning_rate=0.05, subsample=0.9,
              colsample_bytree=0.9, n_jobs=4, verbose=-1, random_state=42)

def pred(m, X, feat):
    if feat == "263":
        X = X[:, :263]
    if isinstance(m, lgb.Booster):
        if m.num_feature() == 2568:
            P = np.zeros((len(X), 2568), dtype=np.float32)
            P[:, :696] = X
            return m.predict(P)
        return m.predict(X)
    return m.predict_proba(X)[:, 1]

def report(name, m, feat):
    p = pred(m, Xte, feat); pch = pred(m, Xch, feat)
    auc = roc_auc_score(yte, p)
    fpr, tpr, thr = roc_curve(yte, p)
    i = int(np.argmin(abs(fpr - 0.01)))
    t01 = float(thr[i])
    pho = pred(m, Xp_ho, feat)
    res = dict(name=name, feat=feat, auc=round(float(auc), 5),
               tpr_at_1fpr=round(float(tpr[i]), 4), threshold_1fpr=t01,
               challenge_at_1fpr=round(float((pch >= t01).mean()), 4),
               challenge_at_030=round(float((pch >= 0.30).mean()), 4),
               ps5_holdout_n=int(len(pho)),
               ps5_holdout_max=round(float(pho.max()), 5),
               ps5_holdout_median=round(float(np.median(pho)), 5),
               ps5_holdout_ge030=int((pho >= 0.30).sum()),
               ps5_holdout_ge090=int((pho >= 0.90).sum()))
    print(json.dumps(res, ensure_ascii=False), flush=True)
    return res

results = []

# 1) 696 + PS5 hard negatives (train part), weight 5
X = np.vstack([Xtr, Xp_tr]); y = np.concatenate([ytr, np.zeros(len(idx_tr), dtype=np.int8)])
w = np.concatenate([np.ones(len(ytr), dtype=np.float32), np.full(len(idx_tr), 5.0, dtype=np.float32)])
t = time.time()
m696 = lgb.LGBMClassifier(**params)
m696.fit(X, y, sample_weight=w)
print("696+hn fit s", round(time.time() - t, 1), flush=True)
m696.booster_.save_model(str(OUT / "ember696_hn.model"))
results.append(report("lgb696+ps5_hn", m696, "696"))

# 2) 696 base (already trained & saved earlier; reuse if present, else train)
base_path = CACHE / "ember696_base.model"
if base_path.exists():
    m696b = lgb.Booster(model_file=str(base_path))
else:
    t = time.time(); m696b = lgb.LGBMClassifier(**params); m696b.fit(Xtr, ytr)
    m696b.booster_.save_model(str(base_path)); print("696 base fit s", round(time.time() - t, 1), flush=True)
results.append(report("lgb696_base", m696b, "696"))

# 3) 263 features + PS5 hard negatives (current console feature set)
t = time.time()
m263 = lgb.LGBMClassifier(**params)
m263.fit(X[:, :263], y, sample_weight=w)
print("263+hn fit s", round(time.time() - t, 1), flush=True)
m263.booster_.save_model(str(OUT / "ember263_hn2.model"))
results.append(report("lgb263+ps5_hn", m263, "263"))

# 4) official full model (2568 padded)
off = lgb.Booster(model_file=str(CACHE / "EMBER2024_ELF.model"))
results.append(report("official_ember2024_2568", off, "696"))

json.dump({"holdout_repos": sorted(holdout), "n_holdout": len(idx_ho), "n_train_ps5": len(idx_tr),
           "results": results}, open(OUT / "metrics.json", "w"), ensure_ascii=False, indent=1)
print("saved", OUT, flush=True)
