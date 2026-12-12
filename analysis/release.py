"""Integrity checks and a conservative release inventory. Run on a clean copy."""
import hashlib
import re
import stat
import subprocess
import xml.etree.ElementTree as ET

from .core import ROOT, require

# Plain text only. Security-sensitive values never need to be pasted into this file.
RISK = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
    r"|(?:[\da-f]{2}:){5}[\da-f]{2}"
    r"|(?:[\da-f]{1,4}:){3,}[\da-f]{1,4}|\b[\da-f]{1,4}::[\da-f:]*"
    r"|[\w.+-]+@[\w.-]+\.[a-z]{2,}|\.(?:arpa|local|lan)\b"
    r"|/(?:home|Users|root|workspace|etc|var/log)/"
    r"|-----BEGIN [^-]+-----|(?:ssh-rsa|ssh-ed25519)\s+\S{16,}"
    r"|(?:privatekey|presharedkey|password|token)\s*[:=]\s*\S{8,}"
    r"|(?:gh[pousr]_|github_pat_|AKIA|sk-proj-)[\w-]{12,}"
    r"|SHA256:[\w+/]{20,}|[A-Za-z0-9+/]{42,}={1,2}(?![=])",
    re.IGNORECASE,
)
TAGS = {"svg", "g", "title", "desc", "text", "rect", "polyline", "circle", "line"}
NAMESPACE = "{http://www.w3.org/2000/svg}"


def read_member(name):
    """Inspect each path component before opening a file, even for broken links."""
    current = ROOT
    for part in name.split("/"):
        current = current / part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            raise ValueError(f"Missing file: {name}") from None
        except OSError:
            raise ValueError(f"Cannot inspect: {name}") from None
        if stat.S_ISLNK(mode):
            raise ValueError(f"Symlink not allowed: {current.relative_to(ROOT).as_posix()}")
        if current == ROOT / name:
            require(stat.S_ISREG(mode), f"Not a regular file: {name}")
        else:
            require(stat.S_ISDIR(mode), f"Not a directory: {current.relative_to(ROOT).as_posix()}")
    try:
        return current.read_bytes()
    except OSError:
        raise ValueError(f"Cannot read: {name}") from None


def manifest():
    expected = {}
    for line in read_member("SHA256SUMS").decode("ascii").splitlines():
        digest, sep, path = line.partition("  ")
        require(sep and re.fullmatch("[0-9a-f]{64}", digest) and
                re.fullmatch(r"[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*", path) and
                all(i not in (".", "..", ".git") for i in path.split("/")) and
                path not in expected and path != "SHA256SUMS", "Invalid manifest entry")
        expected[path] = digest
    require(len(expected) > 0, "Empty manifest")
    return expected


def integrity():
    expected = manifest()
    problems = []
    for path, digest in expected.items():
        try:
            contents = read_member(path)
        except ValueError as exc:
            problems.append(str(exc))
            continue
        if hashlib.sha256(contents).hexdigest() != digest:
            problems.append(f"Checksum differs: {path}")
    if problems:
        unique = dict.fromkeys(problems)
        raise ValueError("Release integrity check failed:\n  " + "\n  ".join(unique))
    return set(expected) | {"SHA256SUMS"}


def audit_text(path, text):
    require(not RISK.search(text), "Potential identifier or secret in release text")
    require(all(c in "\n\t" or c.isprintable() for c in text), "Unexpected control character")
    if path.endswith(".svg"):
        require("<!" not in text and "<?" not in text and "url(" not in text.lower(),
                "Unexpected SVG content")
        for el in ET.fromstring(text).iter():
            require(el.tag in {NAMESPACE + tag for tag in TAGS}, "Unexpected SVG element")
            require(all("href" not in k and not k.lower().startswith("on") and k != "style"
                        for k in el.attrib), "Unexpected SVG attribute")
    if path.endswith(".md"):
        for target in re.findall(r"\]\(([^)]+)\)", text):
            if target.startswith("https://"):
                continue
            t = (ROOT / path).parent / target.split("#")[0]
            # Never include paths outside the checkout in diagnostics.
            require(t.resolve().is_relative_to(ROOT), f"Link outside release in {path}")
            if not t.exists():
                relative = t.resolve().relative_to(ROOT).as_posix()
                raise ValueError(f"Broken relative link in {path}: {relative}")


def release_check():
    """Reject extra local files, links and staged differences, including ignored files."""
    expected = integrity()
    found = set()
    for path in ROOT.rglob("*"):
        rel = path.relative_to(ROOT)
        if rel.parts[0] == ".git":
            continue
        require(not path.is_symlink(), "Symlink in release tree")
        if path.is_dir():
            continue
        name = rel.as_posix()
        require(path.is_file() and name in expected, "Extra file in release tree")
        audit_text(name, path.read_text(encoding="utf-8"))
        found.add(name)
    require(expected == found, "Incomplete release inventory")
    if (ROOT / ".git").exists():
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=ROOT)
        entries = git("ls-files", "--stage", "-z").split(b"\0")[:-1]
        indexed = set()
        for entry in entries:
            meta, name = entry.split(b"\t", 1)
            mode, digest, stage = meta.split()
            require(mode == b"100644" and stage == b"0", "Unexpected Git mode or stage")
            path = name.decode("utf-8")
            require(path in expected, "Unexpected path in Git index")
            require(git("cat-file", "blob", digest.decode()) == (ROOT / path).read_bytes(),
                    "Git index differs from working file: " + path)
            indexed.add(path)
        require(indexed == expected, "Missing from Git index: " + ", ".join(sorted(expected - indexed)))
    return len(expected)
