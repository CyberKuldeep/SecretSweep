"""Scan a working tree (and optionally git history) for leaked secrets.

Tuned for AI-written code: provider keys pasted into frontend files, .env
files committed to git, and secrets inside MCP server configs.
Secret values are never printed - only type, location and length.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist",
             "build", ".next", "target", ".tox"}
CLIENT_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".html", ".htm", ".vue", ".svelte"}
MAX_BYTES = 1_000_000
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PLACEHOLDER_RE = re.compile(
    r"(?i)example|your[_-]|xxx+|changeme|placeholder|dummy|fake|sample|"
    r"process\.env|os\.environ|import\.meta\.env|\$\{|<[^>]+>|\*\*\*")


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    file: str
    line: int
    preview: str  # always redacted: "<redacted len=N>"
    note: str = ""


@dataclass
class Pattern:
    rule: str
    title: str
    severity: str
    regex: re.Pattern
    note: str = ""


PATTERNS: list[Pattern] = [
    Pattern("aws-access-key", "AWS access key ID", "critical",
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Pattern("github-token", "GitHub token", "critical",
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    Pattern("slack-token", "Slack token", "critical",
            re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    Pattern("stripe-secret-key", "Stripe SECRET key", "critical",
            re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
            "Secret keys must only exist on a server."),
    Pattern("stripe-publishable-key", "Stripe publishable key (safe to expose)", "info",
            re.compile(r"\bpk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
            "Publishable keys are designed for browsers; listed for visibility only."),
    Pattern("razorpay-key-id", "Razorpay key ID (public identifier)", "info",
            re.compile(r"\brzp_(?:live|test)_[A-Za-z0-9]{10,}\b"),
            "Key IDs are public; the paired Razorpay secret is what must stay server-side."),
    Pattern("razorpay-secret", "Razorpay secret assignment", "critical",
            re.compile(r"(?i)razorpay[^\n]{0,30}secret[^\n]{0,20}[:=]\s*[\"'][A-Za-z0-9]{16,}[\"']")),
    Pattern("google-api-key", "Google API key", "high",
            re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    Pattern("private-key", "Private key block", "critical",
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    Pattern("jwt", "JSON Web Token (JWT)", "medium",
            re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    Pattern("generic-assignment", "Hard-coded credential assignment", "high",
            re.compile(r"(?i)[\"']?\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
                       r"password|passwd|client[_-]?secret)\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']")),
]


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def bump(severity: str) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    return order[min(len(order) - 1, order.index(severity) + 1)]


def scan_text(text: str, display_file: str, suffix: str = "",
              is_mcp_config: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    client_file = suffix.lower() in CLIENT_SUFFIXES
    in_env_block = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if is_mcp_config and re.search(r'"env"\s*:', line):
            in_env_block = True
        elif is_mcp_config and in_env_block and line.strip() in ("},", "}"):
            in_env_block = False
        for pattern in PATTERNS:
            for match in pattern.regex.finditer(line):
                value = match.group(0)
                if pattern.rule == "generic-assignment":
                    inner = match.group(1)
                    if PLACEHOLDER_RE.search(inner) or PLACEHOLDER_RE.search(line):
                        continue
                    value = inner
                severity = pattern.severity
                notes = [pattern.note] if pattern.note else []
                if client_file and severity != "info":
                    severity = bump(severity)
                    notes.append("FRONTEND-EXPOSED: secret in a client-side file ships to every browser.")
                if is_mcp_config and in_env_block and severity != "info":
                    severity = bump(severity)
                    notes.append("Secret inside MCP config env block - these files get shared/committed often.")
                findings.append(Finding(pattern.rule, pattern.title, severity,
                                        display_file, lineno,
                                        f"<redacted len={len(value)}>",
                                        " ".join(notes)))
    return findings


def is_mcp_name(name: str) -> bool:
    return name in ("mcp.json", ".mcp.json", "claude_desktop_config.json") or \
        name.endswith(".mcp.json")


def load_allowlist(path: Path | None) -> list[str]:
    if path is None:
        return []
    entries = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            entries.append(line)
    return entries


def is_allowlisted(finding: Finding, allowlist: list[str]) -> bool:
    for entry in allowlist:
        if ":" in entry and not entry.startswith(("http:", "https:")):
            rule, _, glob = entry.partition(":")
            if finding.rule == rule.strip() and fnmatch.fnmatch(finding.file, glob.strip()):
                return True
        elif fnmatch.fnmatch(finding.file, entry):
            return True
    return False


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if path.is_file():
            yield path


def scan_tree(root: Path) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    scanned = 0
    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if is_binary(data):
            continue
        scanned += 1
        text = data.decode("utf-8", errors="replace")
        display = str(path)
        findings.extend(scan_text(text, display, path.suffix, is_mcp_name(path.name)))
        if path.name == ".env" or (path.name.startswith(".env.")
                                   and not path.name.endswith(".example")):
            findings.append(Finding(
                "env-committed", ".env file present in working tree", "high",
                display, 1, "<redacted>",
                "If this file is tracked by git, every secret in it is leaked. "
                "Add .env to .gitignore and rotate anything committed."))
    if root.is_dir():
        gitignore = root / ".gitignore"
        ignored = False
        if gitignore.is_file():
            for line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip() in (".env", ".env*", "*.env", ".env.local"):
                    ignored = True
        if not ignored:
            findings.append(Finding(
                "env-not-ignored", ".env is not covered by .gitignore", "medium",
                str(gitignore), 0, "<redacted>",
                "Add a line containing exactly: .env"))
    return findings, scanned


def scan_history(root: Path) -> list[Finding]:
    """Parse `git log -p` added lines. Read-only; never prints secret values."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "log", "-p", "--no-color", "-U0",
             "--pretty=format:commit %H"],
            capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    findings: list[Finding] = []
    commit = "unknown"
    current_file = "unknown"
    for line in proc.stdout.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:12]
        elif line.startswith("diff --git "):
            parts = line.split(" b/")
            current_file = parts[-1] if len(parts) > 1 else "unknown"
        elif line.startswith("+") and not line.startswith("+++"):
            suffix = Path(current_file).suffix
            for finding in scan_text(line[1:], f"{commit}:{current_file}", suffix,
                                     is_mcp_name(Path(current_file).name)):
                finding.line = 0
                finding.note = (finding.note + " Found in git history - deleting the file "
                                "is not enough; rotate the secret.").strip()
                findings.append(finding)
    return findings


HOOK_SCRIPT = """#!/bin/sh
# Installed by SecretSweep. Blocks commits containing likely secrets.
if command -v secretsweep >/dev/null 2>&1; then
  secretsweep .
else
  python3 -m secretsweep .
fi
"""


def install_hook(root: Path) -> Path:
    git_dir = root / ".git"
    if not git_dir.is_dir():
        raise FileNotFoundError(f"no .git directory under {root}")
    hooks = git_dir / "hooks"
    hooks.mkdir(exist_ok=True)
    hook = hooks / "pre-commit"
    hook.write_text(HOOK_SCRIPT, encoding="utf-8")
    hook.chmod(0o755)
    return hook


def build_report(findings: list[Finding], files_scanned: int, suppressed: int) -> dict:
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in SEVERITY_ORDER}
    return {"tool": "secretsweep", "version": __version__,
            "files_scanned": files_scanned, "suppressed_by_allowlist": suppressed,
            "counts": counts, "findings": [asdict(f) for f in findings]}


def render_text(report: dict) -> str:
    lines = [f"SecretSweep {report['version']} - scanned {report['files_scanned']} file(s)",
             "Findings: " + ", ".join(f"{k}={v}" for k, v in report["counts"].items())]
    if report["suppressed_by_allowlist"]:
        lines.append(f"Suppressed by allowlist: {report['suppressed_by_allowlist']}")
    lines.append("")
    real = [f for f in report["findings"] if f["severity"] != "info"]
    if not real:
        lines.append("No secrets found. (Info items, if any, are public identifiers.)")
    for f in report["findings"]:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        lines.append(f"[{f['severity'].upper()}] {f['rule']}: {f['title']}")
        lines.append(f"  {loc}  value: {f['preview']}")
        if f["note"]:
            lines.append(f"  note: {f['note']}")
    return "\n".join(lines)


def render_sarif(report: dict) -> str:
    """SARIF-lite: a minimal SARIF 2.1.0-shaped document."""
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "none"}
    results = []
    for f in report["findings"]:
        results.append({
            "ruleId": f["rule"], "level": level[f["severity"]],
            "message": {"text": f"{f['title']} ({f['preview']})"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": max(1, f["line"])}}}],
        })
    doc = {"version": "2.1.0",
           "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "SecretSweep",
                                          "version": __version__}},
                     "results": results}]}
    return json.dumps(doc, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretsweep",
        description="Scan a working tree (and optionally git history) for leaked secrets. "
                    "Values are never printed.")
    parser.add_argument("path", nargs="?", default=".",
                        help="Directory or file to scan (default: current directory)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text",
                        help="Output format (default: text)")
    parser.add_argument("--history", action="store_true",
                        help="Also scan git history via `git log -p`")
    parser.add_argument("--allowlist", metavar="FILE",
                        help="Allowlist file: one 'rule:path-glob' or 'path-glob' per line")
    parser.add_argument("--hook", action="store_true",
                        help="Install a pre-commit hook into <path>/.git/hooks/pre-commit and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return 2
    if args.hook:
        try:
            hook = install_hook(root)
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Installed pre-commit hook: {hook}")
        return 0
    allowlist: list[str] = []
    if args.allowlist:
        allow_path = Path(args.allowlist)
        if not allow_path.is_file():
            print(f"error: allowlist not found: {allow_path}", file=sys.stderr)
            return 2
        allowlist = load_allowlist(allow_path)
    findings, scanned = scan_tree(root)
    if args.history:
        findings.extend(scan_history(root if root.is_dir() else root.parent))
    kept = [f for f in findings if not is_allowlisted(f, allowlist)]
    report = build_report(kept, scanned, len(findings) - len(kept))
    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(json.dumps(report, indent=2))
    elif fmt == "sarif":
        print(render_sarif(report))
    else:
        print(render_text(report))
    return 1 if any(f.severity != "info" for f in kept) else 0


if __name__ == "__main__":
    raise SystemExit(main())
