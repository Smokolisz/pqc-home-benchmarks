"""Recompute offline and compare to published outputs. Never overwrite the release."""
import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True

from analysis.core import MAIN, ROOT, encode, read_data, require, subset
from analysis.figures import figures
from analysis.tables import tables


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stats", action="store_true", help="Also rebuild the six inference tables")
    parser.add_argument("--release", action="store_true", help="Check a pristine release tree and Git index")
    parser.add_argument("--export", type=Path, help="Also write outputs to a new directory")
    args = parser.parse_args()
    if args.release:
        from analysis.release import release_check
        try:
            print(f"Release inventory and text checks passed ({release_check()} files)")
        except ValueError as exc:
            sys.exit(f"ERROR: {exc}")
    data = read_data()
    totals = sum(len(data[k]) for k in MAIN)
    t = tables(data)
    if args.stats:
        try:
            from analysis.inference import inference
        except ModuleNotFoundError:
            parser.error("Optional dependencies missing. See requirements-stats.txt")
        t.update(inference(data))
    plots = figures(data, t)
    files = {f"results/{k}.csv": encode(v) for k, v in t.items()}
    files.update({f"figures/{k}.svg": v for k, v in plots.items()})
    for path, content in files.items():
        require(content == (ROOT / path).read_bytes(), "Recomputed output differs for " + path)
    if args.export:
        args.export.mkdir(parents=True, exist_ok=False)
        for key, content in files.items():
            dest = args.export / key
            dest.parent.mkdir(exist_ok=True)
            dest.write_bytes(content)
    print(f"{totals:,} main connections, {len(data['nodelay'])//2} additional diagnostic pairs")
    print(f"{len(t)} CSV tables and {len(plots)} SVG figures reproduced exactly")
    ng = t["nginx"]
    print(f"Nginx hybrid minus classical   {ng[0]['median']:+.3f} ms")
    print("Added RTT    IW10 delta    IW20 delta   (ms, chain minus leaf)")
    for r in subset(t["sweep-effects"], contrast="intermediate", iw=10):
        d = r["added_ms"]
        b, = subset(t["sweep-effects"], contrast="intermediate", iw=20, added_ms=d)
        print(f"{d:6}    {r['median']:+11.4f}   {b['median']:+11.4f}")
    if not args.stats:
        print("Add --stats to recalculate the six inference tables.")


if __name__ == "__main__":
    main()
