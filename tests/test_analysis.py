import hashlib
import io
from contextlib import redirect_stdout
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from decimal import Decimal as D
from statistics import median

from analysis.core import MAIN, column, diff, matrix, read_data, subset, sweep_at
from analysis.release import audit_text, integrity
from analysis.tables import tables


class IntegrityChecks(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        root = patch("analysis.release.ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        self.text = b"example"
        self.digest = hashlib.sha256(self.text).hexdigest()

    def manifest(self, *files):
        (self.root / "SHA256SUMS").write_text(
            "".join(f"{self.digest}  {name}\n" for name in files), encoding="ascii")

    def test_all_missing_paths_are_relative(self):
        self.manifest(".gitattributes", ".gitignore", "data/example.csv")
        with self.assertRaises(ValueError) as error:
            integrity()
        for name in (".gitattributes", ".gitignore", "data/example.csv"):
            self.assertIn("Missing file: " + name, str(error.exception))
        self.assertNotIn(str(self.root), str(error.exception))

    def test_link_diagnostics(self):
        with self.assertRaisesRegex(ValueError, r"Broken relative link in README.md: missing.md"):
            audit_text("README.md", "[Example](missing.md)")
        with self.assertRaisesRegex(ValueError, "Link outside release in README.md"):
            audit_text("README.md", "[Example](../outside.md)")
        (self.root / "present.md").write_text("ok", encoding="ascii")
        audit_text("README.md", "[Example](present.md#section)")

    def test_bad_digest_and_nonfile(self):
        self.manifest("x", "y")
        (self.root / "x").write_bytes(b"other")
        (self.root / "y").mkdir()
        with self.assertRaises(ValueError) as error:
            integrity()
        self.assertIn("Checksum differs: x", str(error.exception))
        self.assertIn("Not a regular file: y", str(error.exception))

    def test_dangling_link_and_linked_directory(self):
        self.manifest("x", "data/example.csv")
        (self.root / "real").mkdir()
        (self.root / "real" / "example.csv").write_bytes(self.text)
        try:
            (self.root / "x").symlink_to("missing")
            (self.root / "data").symlink_to("real", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks unavailable")
        with self.assertRaises(ValueError) as error:
            integrity()
        for name in ("x", "data"):
            self.assertIn("Symlink not allowed: " + name, str(error.exception))


class Reproduction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = read_data()
        cls.results = tables(cls.data)

    def test_ordinary_analysis_does_not_require_release_files(self):
        import reproduce
        with patch("sys.argv", ["reproduce.py"]), patch("analysis.release.manifest",
                side_effect=AssertionError("Unexpected manifest check")), redirect_stdout(io.StringIO()):
            reproduce.main()

    def test_denominators(self):
        self.assertEqual(sum(len(self.data[k]) for k in MAIN), 9100)
        self.assertEqual(sum(r["n"] for r in self.results["nodelay"]), 100)
        self.assertEqual(len(self.data["signatures"]), 600)
        self.assertEqual(sum(r["n"] for r in self.results["vpn"]), 112)

    def test_round_alignment(self):
        rows = self.data["nginx"]
        a, b = ("X25519", "X25519MLKEM768")
        grouped = matrix(rows[::-1], (a, b), "group")
        x, y = [column(grouped[k], "tls_ms") for k in (b, a)]
        self.assertEqual(median(diff(x, y)), D("0.406"))
        self.assertNotEqual(median(x) - median(y), median(diff(x, y)))
        with self.assertRaises(ValueError):
            matrix([rows[1], *rows[1:]], (a, b), "group")
        with self.assertRaises(ValueError):
            matrix(rows[:-1], (a, b), "group")

    def test_blocks_and_windows(self):
        for w, expected in ((10, "98.1245"), (20, "0.0765")):
            r, = subset(self.results["sweep-effects"], contrast="intermediate", iw=w, added_ms=100)
            self.assertAlmostEqual(r["median"], float(expected), places=6)
        grid = sweep_at(self.data["sweep"], 100)
        self.assertEqual(column(grid[10, "65-leaf"], "block"), sum(([i]*25 for i in range(1, 5)), []))
        with self.assertRaises(ValueError):
            sweep_at(self.data["sweep"][1:], self.data["sweep"][0]["added_ms"])

    def test_queue_and_compression(self):
        rows = [r for r in self.data["sweep"] if r["added_ms"] >= 25 and r["variant"] == "65-chain"]
        small = subset(rows, iw=10)
        self.assertEqual(len(small), 300)
        self.assertTrue(all(r["queued_at_read"] == 1965 and r["unacked_at_read"] == 10 for r in small))
        z, = subset(self.results["sweep-effects"], contrast="zlib65", iw=10, added_ms=100)
        self.assertAlmostEqual(z["median"], .009)

    def test_factorial(self):
        for metric, effect, expected in (("tls_ms", "authentication", D("1.7784875")),
                                         ("handshake_bytes", "authentication", 8364),
                                         ("handshake_bytes", "kex", 2254)):
            x, = subset(self.results["factorial-effects"], metric=metric, effect=effect)
            self.assertEqual(x["median"], expected)

    def test_ssh(self):
        r = subset(self.data["ssh"], device="sbc", run=2)
        self.assertEqual(median(column(r, "first_follow_us")), 14)
        self.assertEqual(sum(x["first_follow_us"] > 20 for x in r), 56)
        g, = subset(self.results["ssh-paired"], device="router", run=2, metric="second_gap_ms")
        self.assertEqual(g["median"], D("-6.468"))

    def test_dns_and_vpn(self):
        self.assertEqual(column(self.results["resolver"], "median_ms"), [3133, 62, 3561])
        other = subset(self.results["dns-tcp"], group="other", mode="reuse", query_no=2)
        self.assertEqual([(r["n"], r["ok"]) for r in other], [(24, 0), (23, 0)])
        r, = subset(self.results["failure"], scenario="one-off")
        self.assertEqual((r["first_mismatch_s"], r["last_success_s"], r["first_failure_s"]),
                         (177, 286, 292))

    def test_privacy_guards(self):
        for value in (".".join(["192", "0", "2", "1"]), "unit" + "@" + "example.invalid",
                      ":".join(["aa"]*6), "-----" + "BEGIN TEST" + "-----",
                      "<svg><script/></svg>"):
            with self.assertRaises(ValueError):
                audit_text("test.svg" if value.startswith("<") else "test.csv", value)


if __name__ == "__main__":
    unittest.main()
