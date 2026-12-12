"""Optional percentile intervals and signed-rank tests. See docs/methods.md."""
from itertools import combinations
from random import Random
from statistics import median

import numpy as np
from scipy.stats import wilcoxon

from .core import (DELAYS, PHASES, SSH, TLS, VARIANTS, column, diff,
                   factorial_effects, matrix, subset, sweep_at, sweep_effects)


def holm(rows):
    bound = 0
    for rank, r in enumerate(sorted(rows, key=lambda x: x["p_raw"])):
        bound = max(bound, min(1., (len(rows)-rank) * r["p_raw"]))
        r["p_holm"] = bound


def bootstrap(values, rng=None, *, take=None, scale=1, test=False):
    x = np.asarray(values, dtype=float)
    if take is None:
        take = rng.integers(0, len(x), size=(30000, len(x)))
    lo, hi = np.percentile(np.median(x[take], axis=1), [2.5, 97.5])
    result = dict(n=len(x), median=round(float(np.median(x)) / scale, 9),
                  ci_low=round(float(lo) / scale, 9), ci_high=round(float(hi) / scale, 9))
    if test:
        result.update(p_raw=float(wilcoxon(x).pvalue) if np.any(x) else 1., p_holm=None)
    return result


def legacy(values, rng):
    # The earlier runs used Python's random.choices and these zero-based ranks.
    x = list(map(float, values))
    draws = sorted(median(rng.choices(x, k=len(x))) for _ in range(10000))
    return dict(n=len(x), median=round(median(x), 9),
                ci_low=round(draws[250], 9), ci_high=round(draws[9750], 9))


def inference(data):
    ssh, nginx, factorial, chain, router, sweep = [], [], [], [], [], []
    rng = np.random.default_rng(42)
    for device, run in [("router", 1), ("sbc", 1), ("sbc", 2)]:
        labels = SSH if device == "sbc" else SSH[:2]
        grid = matrix(subset(data["ssh"], device=device, run=run), labels, "algorithm")
        family = []
        for a, b in combinations(labels, 2):
            x = diff(column(grid[b], "duration_ms"), column(grid[a], "duration_ms"))
            family.append(dict(device=device, run=run, first=b, reference=a,
                               **bootstrap(x, rng, test=True)))
        holm(family)
        ssh.extend(family)
    rng = Random(42)
    grid = matrix(subset(data["ssh"], device="router", run=2), SSH[:2], "algorithm")
    for k in ("duration_ms", "whole_session_ms", "pre_init_ms", "kex_ms",
              "both_gaps_ms", "first_gap_ms", "second_gap_ms"):
        x = diff(column(grid[SSH[1]], k), column(grid[SSH[0]], k))
        router.append(dict(metric=k, **legacy(x, rng)))
    grid = matrix(data["nginx"], TLS, "group")
    rng = np.random.default_rng(43)
    for k in ("tls_ms", "total_ms", "ttfb_ms", "tcp_ms", "frame_bytes", "frames"):
        x = diff(column(grid[TLS[1]], k), column(grid[TLS[0]], k))
        nginx.append(dict(metric=k, **bootstrap(x, rng, test=True)))
    holm(nginx)
    grid = matrix(data["factorial"], "ABCD")
    rng = np.random.default_rng(44)
    for k in ("tls_ms", "handshake_bytes"):
        family = [dict(metric=k, effect=key, **bootstrap(v, rng, test=True))
                  for key, v in factorial_effects(grid, k).items()]
        holm(family)
        factorial.extend(family)
    rng = Random(45)
    for phase in PHASES:
        grid = matrix(subset(data["chain"], phase=phase), VARIANTS[:3])
        series = {v: column(rows, "tls_ms") for v, rows in grid.items()}
        for v in VARIANTS[1:3]:
            series[v + "-minus-leaf"] = diff(series[v], series["65-leaf"])
        for key, values in series.items():
            chain.append(dict(phase=phase, metric=key, **legacy(values, rng)))
    rng = np.random.default_rng(20261212)
    take = np.concatenate([rng.integers(i*25, (i+1)*25, size=(20000, 25))
                           for i in range(4)], axis=1)
    for d in DELAYS:
        grid = sweep_at(data["sweep"], d)
        for (w, v), rows in grid.items():
            sweep.append(dict(added_ms=d, iw=w, metric=v,
                              **bootstrap(column(rows, "tls_us"), take=take, scale=1000)))
        for w, key, values in sweep_effects(grid):
            sweep.append(dict(added_ms=d, iw=w, metric=key,
                              **bootstrap(values, take=take, scale=1000)))
    return {"ci-ssh": ssh, "ci-router": router, "ci-nginx": nginx,
            "ci-factorial": factorial, "ci-chain": chain, "ci-sweep": sweep}
