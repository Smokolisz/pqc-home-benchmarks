"""Portable SVGs. No external fonts, linked resources, timestamps or plot metadata."""
from html import escape

from .core import MODES, SSH, TLS, column, subset

INK = "#142e43"
MUTED = "#496277"
GRID = "#dce6ec"
COOL = "#006c77"
WARM = "#b54717"
BLUE = "#305999"


class Chart:
    def __init__(self, number, name, title, caption, height):
        self.body = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{height}" '
            f'viewBox="0 0 960 {height}" role="img">',
            f'<title>{escape(title)}</title><desc>{escape(caption)}</desc>',
            '<rect width="100%" height="100%" fill="#ffffff"/>',
            '<g font-family="DejaVu Sans, Arial, sans-serif">']
        self.text(38, 36, f"{number:02}   /   {name.upper()}", 14, COOL, 700)
        self.text(38, 76, title, 27, INK, 700)
        self.text(38, 105, caption, 16, MUTED)

    def text(self, x, y, label, size=15, color=INK, weight=400, anchor="start"):
        self.body.append(f'<text x="{x:.2f}" y="{y:.2f}" font-size="{size}" fill="{color}" '
                         f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(label))}</text>')

    def line(self, x, y, x2, y2, color=GRID, width=1):
        self.body.append(f'<line x1="{x:.2f}" y1="{y:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" '
                         f'stroke="{color}" stroke-width="{width}"/>')

    def curve(self, points, color):
        coords = " ".join(f"{x:.2f},{y:.2f}" for x, y in points)
        self.body.append(f'<polyline points="{coords}" fill="none" stroke="{color}" '
                         'stroke-width="3" stroke-linejoin="round"/>')

    def dot(self, x, y, color):
        self.body.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="5" stroke="white" '
                         f'stroke-width="1.5" fill="{color}"/>')

    def finish(self):
        return ("\n".join(self.body + ["</g>", "</svg>", ""])).encode("utf-8")


def sweep(t):
    c = Chart(1, "TLS 1.3   /   Certificate chain",
              "An extra certificate can cost almost a round trip",
              "ML-DSA-65 chain minus leaf. Each point shows the median of 100 paired differences.", 520)
    x = lambda delay: 86 + delay * 6.85
    y = lambda ms: 425 - float(ms) * 2.75
    for v in (0, 25, 50, 75, 100):
        c.line(86, y(v), 772, y(v), MUTED if not v else GRID)
        c.text(72, y(v)+5, v, 14, MUTED, anchor="end")
    for d in (0, 5, 10, 25, 50, 100):
        c.text(x(d), 467, d, 14, MUTED, anchor="middle")
    c.text(40, 133, "Extra TLS time (ms)", 14, INK, 700)
    c.text(428, 498, "Added round-trip delay (ms)", 15, INK, 700, "middle")
    for w, color in [(20, COOL), (10, WARM)]:
        rows = subset(t["sweep-effects"], contrast="intermediate", iw=w)
        pts = [(x(r["added_ms"]), y(r["median"])) for r in rows]
        c.curve(pts, color)
        for i, (a, b) in enumerate(pts):
            if i == 0:
                # Both LAN points are coincident to within one pixel.
                continue
            c.dot(a, b, color)
        a, b = pts[-1]
        c.text(793, b-5, f"IW{w}", 14, color, 700)
        c.text(793, b+21, f'{rows[-1]["median"]:.2f} ms', 20, color, 700)
    c.dot(86, y(subset(t["sweep-effects"], contrast="intermediate", iw=10)[0]["median"]), INK)
    c.text(86, 194, "At zero added delay", 15, MUTED)
    for i, w in enumerate((10, 20)):
        value = subset(t["sweep-effects"], contrast="intermediate", iw=w)[0]["median"]
        c.text(86, 220 + 23*i, f"IW{w}   +{value:.2f} ms", 16, (WARM, COOL)[i], 700)
    return c.finish()


def ecdf(data):
    c = Chart(2, "Nginx   /   key exchange", "Hybrid handshakes took 0.406 ms longer",
              "Cumulative share of completed handshakes. Each group has 100 observations.", 448)
    x = lambda value: 88 + (float(value)-2.8) * 655
    y = lambda value: 372 - value * 200
    for q in (0, 25, 50, 75, 100):
        c.line(88, y(q/100), 874, y(q/100))
        c.text(74, y(q/100)+5, str(q)+"%", 14, MUTED, anchor="end")
    for i in range(7):
        v = 2.8 + i/5
        c.text(x(v), 395, f"{v:.1f}", 14, MUTED, anchor="middle")
    for i, color in enumerate((COOL, WARM)):
        c.line(88+i*230, 139, 120+i*230, 139, color, 4)
        c.text(130+i*230, 144, TLS[i], 15, color, 700)
        times = sorted(column(subset(data["nginx"], group=TLS[i]), "tls_ms"))
        pts = [(x(2.8), y(0))]
        for j, v in enumerate(times):
            pts.extend([(x(v), y(j/len(times))), (x(v), y((j+1)/len(times)))])
        c.curve(pts + [(x(4), y(1))], color)
    c.text(480, 427, "TLS handshake time (ms)", 15, INK, 700, "middle")
    return c.finish()


def bars(num, topic, title, caption, rows, limit):
    c = Chart(num, topic, title, caption, 165 + 47*len(rows))
    for j, (label, value, display, color) in enumerate(rows):
        y = 149 + j*47
        c.text(38, y+5, label, 15, INK, 600)
        c.line(298, y, 768, y, "#eff4f7", 18)
        c.line(298, y, 298+470*float(value)/limit, y, color, 18)
        c.text(915, y+6, display, 16, color, 700, "end")
    return c.finish()


def figures(data, t):
    out = {"sweep": sweep(t), "nginx": ecdf(data)}
    labels = ["X25519 / ECDSA", "Hybrid / ECDSA", "X25519 / ML-DSA-65", "Hybrid / ML-DSA-65"]
    out["factorial"] = bars(3, "TLS   /   message sizes", "Authentication added the most bytes",
        "Median handshake message bytes per connection, excluding record headers. 100 rounds.",
        [(name, r["handshake_bytes"], f'{r["handshake_bytes"]:,.0f} B', color)
         for name, r, color in zip(labels, t["factorial"], (COOL, COOL, WARM, WARM))], 12000)
    out["ssh"] = bars(4, "SSH   /   second run", "An ACK gap outlasted key exchange",
        "Median time on the wire, in milliseconds. Each method was measured in 100 sessions.",
        [(name+" / "+label, r[k], f"{r[k]:.2f} ms", color)
         for alg, name in zip(SSH, ["X25519", "SNTRUP761", "ML-KEM"])
         for r in subset(t["ssh"], device="sbc", run=2, algorithm=alg)
         for label, k, color in [("key exchange", "kex_total_ms", COOL), ("ACK gap", "first_gap_ms", WARM)]], 45)
    out["signatures"] = bars(5, "Signatures   /   message size", "Signature lengths span two orders of magnitude",
        "Largest signature in each native single-board signing run. The message was 1,024 bytes.",
        [(r["algorithm"], r["max_bytes"], f'{r["max_bytes"]:,} B', BLUE)
         for r in sorted(subset(t["signatures"], device="sbc", profile="native", operation="sign"),
                         key=lambda r: r["max_bytes"])], 18000)
    out["dns"] = bars(6, "DNS   /   resolver test", "Pausing TCP reuse shortened lookups on this path",
        "Median wall time across 16 queries per phase. The same test cases ran in each phase.",
        [(r["phase"]+" / reuse "+("off" if not r["max_reuse"] else "on"), r["median_ms"],
          f'{r["median_ms"]:,.0f} ms', WARM if r["max_reuse"] else COOL) for r in t["resolver"]], 3700)
    out["vpn"] = bars(7, "VPN   /   TCP forward", "The three tunnel modes delivered similar rates",
        "Median receiver throughput across five forward runs. Modes ran in a fixed sequence.",
        [(name, r["receiver_mbps"], f'{r["receiver_mbps"]:.2f} Mb/s', COOL if i else BLUE)
         for i, (mode, name) in enumerate(zip(MODES, ["Ethernet", "WireGuard", "WireGuard + static PSK",
                                                     "WireGuard + Rosenpass"]))
         for r in subset(t["vpn"], group="tcp-forward", mode=mode)], 1000)
    return out
