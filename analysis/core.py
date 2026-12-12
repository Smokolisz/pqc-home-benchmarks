"""Small, strict helpers for the public data release. No network access."""
import csv
import io
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
MAIN = dict(ssh=1000, nginx=200, factorial=400, chain=1500, sweep=6000)
COUNTS = {**MAIN, "nodelay": 200, "signatures": 600, "sha256": 15, "kem": 18,
          "vpn": 112, "pings": 1125, "rotations": 7, "failure": 119,
          "dns-tcp": 351, "resolver": 54, "dnssec": 4, "public-tls": 3}
DELAYS = (0, 5, 10, 25, 50, 100)
WINDOWS = (10, 20)
VARIANTS = ("65-leaf", "65-chain", "44-chain", "65-compressed", "44-compressed")
PHASES = ("LAN", "A", "B1", "B2", "A2")
SSH = ("X25519", "SNTRUP761-X25519", "MLKEM768-X25519")
TLS = ("X25519", "X25519MLKEM768")
MODES = ("ethernet", "wireguard", "static-psk", "rosenpass")
LABELS = set("algorithm device group operation variant mode phase case profile status "
             "sample outcome scenario psk_match ping offer resolver".split())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_data():
    data = {}
    for name, count in COUNTS.items():
        with (ROOT / "data" / (name + ".csv")).open(encoding="ascii", newline="") as f:
            reader = csv.DictReader(f)
            rows = []
            for row in reader:
                require(None not in row and None not in row.values(), name + " invalid row")
                rows.append({k: (None if v == "" else v if k in LABELS else
                                 Decimal(v) if "." in v else int(v)) for k, v in row.items()})
            require(len(rows) == count, name + " unexpected row count")
            data[name] = rows
    return data


def format_cell(x):
    if isinstance(x, Decimal):
        return format(x.normalize(), "f") if x else "0"
    if isinstance(x, float):
        return format(x, ".12g")
    return x


def encode(rows):
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(rows[0])
    for row in rows:
        require(list(row) == list(rows[0]), "Inconsistent output schema")
        writer.writerow([format_cell(v) for v in row.values()])
    return out.getvalue().encode("ascii")


def groups(rows, *keys):
    out = defaultdict(list)
    for r in rows:
        out[tuple(r[k] for k in keys)].append(r)
    return dict(out)


def subset(rows, **filters):
    return [r for r in rows if all(r[k] == v for k, v in filters.items())]


def matrix(rows, labels, key="variant", n=100, blocks=1, check_order=True):
    """Align arms by block and round. Reject missing, duplicate or unpaired observations."""
    by_round = groups(rows, "block", "round") if blocks > 1 else groups(rows, "round")
    expected = [(b, i) if blocks > 1 else (i,) for b in range(1, blocks + 1)
                for i in range(1, n + 1)]
    require(sorted(by_round) == expected, "Unexpected set of rounds")
    result = {k: [] for k in labels}
    for ix in expected:
        batch = by_round[ix]
        if check_order:
            require(sorted(r["position"] for r in batch) == list(range(1, len(labels) + 1)),
                    "Positions are not a permutation")
        seen = set()
        for row in batch:
            k = key(row) if callable(key) else row[key]
            require(k in result and k not in seen, "Unexpected or repeated arm")
            seen.add(k)
            result[k].append(row)
        require(len(seen) == len(labels), "Missing arm")
    return result


def column(rows, key):
    return [r[key] for r in rows]


def med(rows, key):
    values = column(rows, key)
    if all(v is None for v in values):
        return None
    require(None not in values, "Partly missing column " + key)
    return median(values)


def quantile(values, p):
    s = sorted(values)
    i, rem = divmod((len(s) - 1) * p, 100)
    return s[i] if not rem else s[i] + (s[i + 1] - s[i]) * Decimal(rem) / 100


def diff(x, y):
    return [a - b for a, b in zip(x, y, strict=True)]


def describe(values, scale=1):
    return dict(n=len(values), median=median(values) / scale,
                p05=quantile(values, 5) / scale, p95=quantile(values, 95) / scale,
                positive=sum(x > 0 for x in values), negative=sum(x < 0 for x in values),
                ties=values.count(0))


def factorial_effects(grid, key):
    a, b, c, d = (column(grid[k], key) for k in "ABCD")
    return {"B-A": diff(b, a), "C-A": diff(c, a), "D-B": diff(d, b),
            "D-C": diff(d, c), "D-A": diff(d, a),
            "interaction": diff(diff(d, c), diff(b, a)),
            "kex": [(j-i+l-k)/Decimal(2) for i, j, k, l in zip(a, b, c, d)],
            "authentication": [(k-i+l-j)/Decimal(2) for i, j, k, l in zip(a, b, c, d)]}


def sweep_at(rows, delay):
    labels = [(w, v) for w in WINDOWS for v in VARIANTS]
    return matrix(subset(rows, added_ms=delay), labels, lambda r: (r["iw"], r["variant"]),
                  n=25, blocks=4)


def sweep_effects(grid):
    by_window = {}
    for w in WINDOWS:
        s = {v: column(grid[w, v], "tls_us") for v in VARIANTS}
        pairs = {"intermediate": ("65-chain", "65-leaf"),
                 "compressed_vs_leaf": ("65-compressed", "65-leaf"),
                 "zlib65": ("65-compressed", "65-chain"),
                 "zlib44": ("44-compressed", "44-chain"),
                 "44_vs_65_leaf": ("44-chain", "65-leaf")}
        for label, (a, b) in pairs.items():
            yield w, label, diff(s[a], s[b])
        by_window[w] = diff(s["65-chain"], s["65-leaf"])
    yield "10-20", "interaction", diff(by_window[10], by_window[20])
    yield "10-20", "same_chain", diff(column(grid[10, "65-chain"], "tls_us"),
                                     column(grid[20, "65-chain"], "tls_us"))
