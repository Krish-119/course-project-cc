"""FR-010,012,013,016 W7. Run from repo root, PYTHONPATH=platform;. OMP_NUM_THREADS=1"""
import hashlib
import json
import shutil
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ml_cohort import cohort
data = list(cohort())
digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
assert digest == "9fe947a83b47f9fdd363848f826017bc83c24ee96a674c2ec4ffa42b8ed06739"

import numpy as np
import torch
from sklearn.metrics import f1_score
from context.generalized_observer import build_evidence_snapshot_v2
from experiments.datasets.generalized_episodes import build_grouped_cohort, TARGET_CLASSES
from ranking.generalized_engine import SUBCASE_RULES, extract_generalized_feature_vector, diagnose_generalized_incident
from ranking.generalized_ml import TemporalCNN1D, compute_ece_brier, load_generalized_artifact
from worker.main import IntelligenceWorker

out = Path("reports/carbon_deep_review")
art = Path("platform/ranking/artifacts/generalized_v2")
worker = IntelligenceWorker()
bundle = worker.generalized_model
assert tuple(bundle.classes) == TARGET_CLASSES
result = dict(cohort=digest, primary=bundle.primary_name, calibrated=bundle.calibration_accepted)
with tempfile.TemporaryDirectory() as tmp:
    copy = Path(tmp)
    for name in ("metadata.json", "model.joblib"):
        shutil.copy(art/name, copy)
    meta = json.loads((copy/"metadata.json").read_text())
    meta["classes"].reverse()
    (copy/"metadata.json").write_text(json.dumps(meta))
    result["manifest_disagreement"] = load_generalized_artifact(copy).classes != meta["classes"]
    with (copy/"model.joblib").open("ab") as f:
        f.write(b"0")
    try:
        load_generalized_artifact(copy)
    except ValueError as error:
        result["tamper"] = str(error)
    else:
        raise AssertionError("SEC-03")

splits = build_grouped_cohort()
result["splits"] = {}
ids, rows = set(), set()
for name, s in splits.items():
    new = set(s.episode_ids)
    vectors = {x.tobytes() for x in s.X_tab}
    result["splits"][name] = dict(episodes=len(new), id_overlap=len(ids & new),
        row_overlap=len(rows & vectors), sli_fault_agreement=float(np.mean(
            s.X_tab[:,bundle.feature_names.index("sli_degraded")] == (s.y_cls!=0))),
        healthy=int(sum(s.y_cls==0)), total=len(s.y_cls))
    ids.update(new)
    rows.update(vectors)
cnn = TemporalCNN1D()
cnn.load_state_dict(torch.load(art/"temporal_cnn.pt", map_location="cpu", weights_only=True))
cnn.eval()


def score(x, y, seq=None):
    probs = dict(lr=bundle.logreg.predict_proba(bundle.scaler.transform(x)), hgb=bundle.gbdt.predict_proba(x))
    if seq is not None:
        with torch.no_grad():
            probs["cnn"] = torch.softmax(cnn(torch.from_numpy(seq)),1).numpy()
    metrics = {}
    for model, p in probs.items():
        correct = p.argmax(1)==y
        metrics[model] = dict(n=len(y), correct=int(sum(correct)),
            macro_f1=float(f1_score(y,p.argmax(1),labels=np.unique(y),average="macro")),
            raw_ece_brier=compute_ece_brier(p.max(1),correct))
    return metrics


result["old"] = score(s.X_tab,s.y_cls,s.X_seq)
x, y = [], []
for case, signals, truth in data:
    if "unknown" in truth.values():
        continue
    for ent, sig in signals.items():
        x.append(extract_generalized_feature_vector(sig))
        y.append(bundle.classes.index(truth.get(ent,"TRF-01")))
x,y = np.stack(x),np.array(y)
result["fresh"] = score(x,y)
result["fault_only"] = score(x[y!=0],y[y!=0])
x[:,bundle.feature_names.index("sli_degraded")] = 0
result["masked_sli"] = score(x,y)

for mode in ("rules","worker"):
    results = defaultdict(Counter)
    singles = []
    run = worker.diagnose_generalized if mode=="worker" else diagnose_generalized_incident
    for i,(case, signals, truth) in enumerate(data):
        d = run(incident_id=f"case-{i}",signals_by_entity=signals)
        c = results[case]
        c["episodes"] += 1
        if len(truth)==1 and "unknown" not in truth.values():
            hs = [] if d.abstained else d.hypotheses
            ranks = [h.rank for h in hs if truth.get(h.entity_id)==h.catalogue_id and h.support_state=="SUPPORTED"]
            singles.append([int(bool(hs)), int(bool(hs) and hs[0].entity_id in truth), int(1 in ranks),
                int(bool(ranks) and min(ranks)<=3),1/min(ranks) if ranks else 0,
                int(bool(hs) and hs[0].catalogue_id=="TRF-01")])
            if hs and hs[0].catalogue_id=="TRF-01" and ranks:
                result.setdefault(mode+"_repro",dict(index=i,truth=truth,ranked=[(h.entity_id,h.catalogue_id,h.ranking_score) for h in hs]))
        if d.abstained:
            c["abstained"] += 1
            continue
        top = d.hypotheses[0]
        c["completed"] += 1
        c["component"] += int(top.entity_id in truth)
        c["joint"] += int(truth.get(top.entity_id)==top.catalogue_id)
        if case=="dual":
            c["both"] += int(all(any(h.entity_id==e and h.catalogue_id==label and h.support_state=="SUPPORTED"
                for h in d.hypotheses) for e,label in truth.items()))
        if mode=="worker" and case in ("missing","novel","conflict","healthy"):
            result.setdefault("examples",{}).setdefault(case, top.model_dump(mode="json"))
    result[mode] = results
    arr = np.array(singles)
    boot = arr[np.random.default_rng(222).integers(0,len(arr),(4000,len(arr)))].mean(axis=1)
    result[mode+"_single"] = dict(mean=arr.mean(axis=0).tolist(),ci=np.quantile(boot,[.025,.975],axis=0).tolist())

t = datetime(2026,12,14,tzinfo=timezone.utc)
result["snapshots"] = {}
for case, values, age, delay in [("fresh",[1],0,0),("future_event",[1],-10,0),
    ("future_ingest",[1],0,10),("stale",[1],120,0),("before_window",[1],40,0),
    ("conflict_a",[0,1],0,0),("conflict_b",[1,0],0,0)]:
    snap = build_evidence_snapshot_v2(snapshot_id="s",incident_id="i",application_id="app",cluster_id="c",
        window_start_utc=t-timedelta(seconds=30),window_end_utc=t,analysis_cutoff_utc=t,
        source_health={"metrics":"AVAILABLE"},raw_items=[dict(entity_uid="archive",source=f"source-{v}",
            evidence_id=f"ev-{v}",signal_type="metric",measure="inode_exhausted",value=v,
            event_time_utc=t-timedelta(seconds=age),ingested_time_utc=t+timedelta(seconds=delay-age)) for v in values])
    d = worker.diagnose_generalized(incident_id="i",snapshot=snap)
    result["snapshots"][case] = [len(snap.evidence_conflicts),[e.availability for e in snap.evidence_items],
        d.status,d.hypotheses[0].catalogue_id,d.hypotheses[0].ranking_score,d.capability_level]
rules = Counter(r.parent_id for r in SUBCASE_RULES)
catalogue = json.loads(Path("contracts/registries/failure_catalogue_v2.json").read_text())
result["catalogue"] = {e["catalogue_id"]:dict(learned=e["catalogue_id"] in bundle.classes,
    rules=rules[e["catalogue_id"]]) for e in catalogue["entries"]}
(out/"04_results.json").write_text(json.dumps(result,indent=2))
print(json.dumps({k:v for k,v in result.items() if k!="catalogue"}))
