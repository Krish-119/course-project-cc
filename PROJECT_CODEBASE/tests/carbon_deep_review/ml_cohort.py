"""FR-016, FR-012, W7. Independent synthetic evaluation, frozen before loading models."""
import hashlib
import json
import random
from pathlib import Path


def cohort():
    rng = random.Random(827441)
    u = rng.uniform
    for case in ("healthy", "cpu", "network", "pool", "disk", "external", "dual", "novel", "missing", "conflict"):
        for _ in range(24):
            names = ["indexer", "thumbnail", "archive"]
            rng.shuffle(names)
            a, b, _ = names
            signals = {n: dict(cpu_util=u(.48,.93), demand_ratio=u(1.3,3.8),
                cpu_throttled_ratio=u(.01,.13), memory_limit_ratio=u(.5,.88),
                db_conn_headroom_ratio=u(.35,.8), net_probe_latency_z=u(.25,1.3),
                net_probe_loss_ratio=u(.001,.025), sli_degraded=0) for n in names}
            for row in signals.values():
                row["cpu_headroom"] = 1-row["cpu_util"]
            truth = {}
            def inject(n, label, **features):
                truth[n] = label
                signals[n].update(sli_degraded=1, **features)
            if case in ("cpu","dual"):
                inject(a,"RES-01",cpu_util=.97,cpu_headroom=.03)
            if case in ("network","dual"):
                inject(b,"NET-01",net_probe_latency_z=u(1.7,4.8),net_probe_loss_ratio=u(.012,.07))
            if case == "pool":
                inject(b,"DB-01",pool_acquire_wait_z=u(.65,3.3))
            if case == "disk":
                inject(a,"STO-01",inode_exhausted=True)
            if case == "external":
                inject(a,"EXT-01",external_dep_unavail=True)
            if case == "novel":
                inject(a,"unknown",codec_lock_contention=True)
            if case == "missing":
                signals = {a: {"sli_degraded":1}, b:{}}
                truth[a] = "unknown"
            if case == "conflict":
                inject(a,"unknown",cpu_util=.98,cpu_headroom=.66)
            yield case, signals, truth


if __name__ == "__main__":
    data = list(cohort())
    print(hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest())
