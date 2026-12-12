"""Recompute descriptive tables from the reduced observations."""
from collections import Counter
from decimal import Decimal
from itertools import combinations
from statistics import median

from .core import (DELAYS, MODES, PHASES, SSH, TLS, VARIANTS, WINDOWS, column,
                   describe, diff, factorial_effects, groups, matrix, med,
                   quantile, require, subset, sweep_at, sweep_effects)


def connections(data):
    ssh, paired = [], []
    for device, labels in (("router", SSH[:2]), ("sbc", SSH)):
        for run in (1, 2):
            grid = matrix(subset(data["ssh"], device=device, run=run), labels, "algorithm")
            for alg, rows in grid.items():
                fields = list(rows[0])[5:]
                ssh.append(dict(device=device, run=run, algorithm=alg, n=len(rows),
                                **{k: med(rows, k) for k in fields}))
            for a, b in combinations(labels, 2):
                for key in ("duration_ms", "pre_init_ms", "kex_ms", "first_gap_ms",
                            "second_gap_ms", "both_gaps_ms", "tcp_payload_bytes"):
                    if grid[a][0][key] is None:
                        continue
                    values = diff(column(grid[b], key), column(grid[a], key))
                    paired.append(dict(device=device, run=run, first=b, reference=a, metric=key,
                                       **describe(values)))
    tls = matrix(data["nginx"], TLS, "group")
    require(all((r["http_code"], r["ssl_verify_result"], r["resumed"]) == (200, 0, 0)
                for r in data["nginx"]), "Unexpected HTTPS response or session resumption")
    nginx = []
    for key in ("tls_ms", "total_ms", "ttfb_ms", "tcp_ms", "client_hello_bytes",
                "server_hello_bytes", "client_keyshare_bytes", "server_keyshare_bytes",
                "tcp_payload_bytes", "frame_bytes", "frames"):
        a, b = [column(tls[k], key) for k in TLS]
        nginx.append(dict(metric=key, classic=median(a), hybrid=median(b), **describe(diff(b, a))))
    grid = matrix(data["factorial"], "ABCD")
    messages = "client_hello server_hello encrypted_extensions certificate certificate_verify server_finished client_finished".split()
    for r in data["factorial"]:
        require(r["handshake_bytes"] == sum(r[k + "_bytes"] for k in messages),
                "TLS messages do not add up")
    variants, effects = [], []
    for v, rows in grid.items():
        variants.append(dict(variant=v, n=len(rows), median_ms=med(rows, "tls_ms"),
                             p95_ms=quantile(column(rows, "tls_ms"), 95),
                             **{k: med(rows, k) for k in rows[0] if k.endswith("_bytes")}))
    for key in ("tls_ms", "handshake_bytes", "certificate_bytes", "certificate_verify_bytes"):
        for label, values in factorial_effects(grid, key).items():
            effects.append(dict(metric=key, effect=label, **describe(values)))
    return {"ssh": ssh, "ssh-paired": paired, "nginx": nginx, "factorial": variants,
            "factorial-effects": effects}


def transport(data):
    chain, sweep, contrasts, blocks, pilot = [], [], [], [], []
    for phase in PHASES:
        grid = matrix(subset(data["chain"], phase=phase), VARIANTS[:3])
        for v, rows in grid.items():
            for r in rows:
                if phase == "B1":
                    require(all(r[k] is None for k in list(r)[6:]), "Unexpected B1 capture")
                else:
                    require(r["server_flight_bytes"] == r["before_first_ack_bytes"] +
                            r["after_first_ack_bytes"], "First ACK byte split")
            delta = diff(column(rows, "tls_ms"), column(grid["65-leaf"], "tls_ms"))
            chain.append(dict(phase=phase, iw=20 if phase.startswith("B") else 10,
                              added_ms=0 if phase == "LAN" else 25, variant=v,
                              delta_vs_leaf_ms=median(delta), positive=sum(x > 0 for x in delta),
                              **{k: med(rows, k) for k in list(rows[0])[4:]}))
    for r in data["sweep"] + data["nodelay"]:
        require(r["flight_written"] == r["sent_at_read"] + r["queued_at_read"] ==
                r["cert_msg_bytes"] + (4684 if r["variant"].startswith("65") else 3795),
                "Socket byte accounting")
        require(r["retrans_at_accept"] == 0, "Unexpected retransmission")
    for d in DELAYS:
        grid = sweep_at(data["sweep"], d)
        for (w, v), rows in grid.items():
            require(len(set(column(rows, "flight_written"))) == 1, "Flight changed")
            sweep.append(dict(added_ms=d, iw=w, variant=v, n=len(rows),
                              tls_ms=med(rows, "tls_us") / 1000, tcp_ms=med(rows, "tcp_us") / 1000,
                              **{k: med(rows, k) for k in list(rows[0])[8:]},
                              queued_n=sum(r["queued_at_read"] > 0 for r in rows),
                              full_noack_queued_n=sum(r["cwnd_at_read"] == r["unacked_at_read"]
                                                     and r["acked_at_read"] == 0
                                                     and r["queued_at_read"] > 0 for r in rows)))
        for w, label, values in sweep_effects(grid):
            meta = dict(added_ms=d, iw=w, contrast=label)
            contrasts.append(dict(**meta, **describe(values, 1000)))
            for i in range(4):
                blocks.append(dict(**meta, block=i + 1,
                                   median_ms=median(values[i*25:i*25+25]) / 1000))
    for w in WINDOWS:
        for v in VARIANTS:
            pair = matrix(subset(data["nodelay"], iw=w, variant=v), [0, 1], "nodelay",
                          n=10, check_order=False)
            a, b = pair[0], pair[1]
            require(column(a, "position") == column(b, "position") and
                    column(a, "arm").count(1) == 5 and all(x["arm"] + y["arm"] == 3 and
                    x["added_ms"] == y["added_ms"] == 25 for x, y in zip(a, b)), "Pilot balance")
            delta = diff(column(a, "tls_us"), column(b, "tls_us"))
            pilot.append(dict(iw=w, variant=v, off_ms=med(a, "tls_us") / 1000,
                              on_ms=med(b, "tls_us") / 1000, off_queue_B=med(a, "queued_at_read"),
                              on_queue_B=med(b, "queued_at_read"), **describe(delta, 1000)))
    return {"chain": chain, "sweep": sweep, "sweep-effects": contrasts,
            "sweep-blocks": blocks, "nodelay": pilot}


def cpu(data):
    sig, kem, sha = [], [], []
    batches = groups(data["signatures"], "device", "profile", "algorithm", "operation")
    require(len(batches) == 120, "Missing signature group")
    for (device, profile, alg, op), rows in batches.items():
        require(sorted(column(rows, "round")) == [1, 2, 3, 4, 5], "Signature rounds")
        for r in rows:
            require(r["message_bytes"] == 1024 and abs(r["elapsed_s"] * 1000000 / r["count"]
                    - r["mean_us"]) < Decimal("0.001"), "Batch timing mismatch")
        t = med(rows, "mean_us")
        ratio = (round(t / med(batches[device, "baseline", alg, op], "mean_us"), 5)
                 if device == "sbc" and profile != "native" else None)
        sig.append(dict(device=device, profile=profile, algorithm=alg, operation=op,
                        n_batches=len(rows), operations=sum(column(rows, "count")),
                        median_us=t, ratio_to_baseline=ratio, spki_bytes=med(rows, "public_spki_der_bytes"),
                        min_bytes=min(column(rows, "signature_min_bytes")) if op == "sign" else None,
                        max_bytes=max(column(rows, "signature_max_bytes")) if op == "sign" else None))
    for (device, alg), rows in groups(data["kem"], "device", "algorithm").items():
        require(len(rows) == 3, "KEM repeats")
        kem.append(dict(device=device, algorithm=alg,
                        **{k + "_us": round(1000000 / med(rows, k), 6)
                           for k in ("keygen", "encaps", "decaps")}))
    for (dev, profile), rows in groups(data["sha256"], "device", "profile").items():
        sha.append(dict(device=dev, profile=profile, MB_per_s=med(rows, "kB_per_s") / 1000))
    return {"signatures": sig, "kem": kem, "sha256": sha}


def networking(data):
    resolver, dns, vpn, pings, failure = [], [], [], [], []
    for phase in ("A", "B", "A2"):
        rows = subset(data["resolver"], phase=phase)
        control = subset(rows, round=0)
        require({(r["case"], r["status"], r["ad"]) for r in control} ==
                {("classical-valid", "NOERROR", 1), ("classical-invalid", "SERVFAIL", 0)},
                "DNSSEC control")
        measured = [r for r in rows if r["round"] > 0]
        matrix(measured, ["pq-" + k for k in ("valid", "invalid", "upgrade", "downgrade")],
               "case", 4, check_order=False)
        times = column(measured, "wall_ms")
        resolver.append(dict(phase=phase, max_reuse=rows[0]["max_reuse"], n=len(times),
                             median_ms=median(times), min_ms=min(times), max_ms=max(times),
                             over_1s=sum(t > 1000 for t in times), ad_count=sum(column(measured, "ad"))))
    for sample in ("initial", "path-A", "path-B"):
        rows = subset(data["dns-tcp"], sample=sample)
        for label in (["all"] if sample == "initial" else ["all", "control", "other"]):
            s = [r for r in rows if label == "all" or (label == "control") == (r["case"] == "control")]
            for mode, seq in [("fresh", None), ("reuse", 1), ("reuse", 2)]:
                tally = Counter(r["outcome"] for r in s if r["mode"] == mode and
                                (seq is None or r["query_no"] == seq))
                dns.append(dict(sample=sample, group=label, mode=mode, query_no=seq or "both",
                                n=sum(tally.values()), **{k: tally[k] for k in ("ok", "timeout", "reset", "eof")}))
    for mode in MODES:
        groups_by_test = groups(subset(data["vpn"], mode=mode), "group")
        require(len(groups_by_test) == 8, "Missing throughput arm")
        for (test,), rows in groups_by_test.items():
            n = 5 if test.startswith("tcp") else 3
            require(sorted(column(rows, "round")) == list(range(1, n+1)), "Throughput rounds")
            vpn.append(dict(mode=mode, group=test, n=n, receiver_mbps=med(rows, "receiver_mbps"),
                            cpu_pct=med(rows, "cpu_pct"), lost_percent=med(rows, "lost_percent"),
                            retransmits=med(rows, "retransmits")))
    for (mode,), rows in groups(data["pings"], "mode").items():
        pings.append(dict(mode=mode, replies=len(rows), median_ms=med(rows, "rtt_ms"),
                          p95_ms=quantile(column(rows, "rtt_ms"), 95)))
    for (s,), rows in groups(data["failure"], "scenario").items():
        def first(key, value):
            return min(column(subset(rows, **{key: value}), "elapsed_s"), default=None)
        ok = subset(rows, ping="ok")
        failure.append(dict(scenario=s, probes=len(rows), replies=len(ok),
                            first_new_handshake_s=first("new_handshake", 1),
                            first_mismatch_s=first("psk_match", "no"),
                            last_success_s=max(column(ok, "elapsed_s")), first_failure_s=first("ping", "fail")))
    rot = data["rotations"]
    spacing = column(rot, "interval_since_previous_s")[1:]
    rotations = [dict(n=len(rot), udp_B=med(rot, "udp_payload_bytes"), frame_B=med(rot, "frame_bytes"),
                      min_ms=min(column(rot, "duration_ms")), max_ms=max(column(rot, "duration_ms")),
                      spacing_s=median(spacing), udp_bps=round(med(rot, "udp_payload_bytes") * 8 / median(spacing), 3))]
    return {"resolver": resolver, "dns-tcp": dns, "vpn": vpn, "pings": pings,
            "failure": failure, "rotations": rotations}


def tables(data):
    return {**connections(data), **transport(data), **cpu(data), **networking(data)}
