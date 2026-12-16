"""Defensive static security linter for repositories (read-only, stdlib only).

Scans Python source (via AST), GitHub Actions workflows, systemd unit files, and
text files for common defensive hygiene gaps:
  - Python AST: eval/exec, subprocess(..., shell=True), pickle.loads/load,
    yaml.load without SafeLoader, verify=False in HTTP calls.
  - GitHub Actions: unpinned `uses:` actions (missing 40-char SHA), missing or
    overbroad `permissions:`, `pull_request_target` trigger.
  - systemd units: missing `NoNewPrivileges=true` or `UMask=0077`.
  - Secret hygiene: common token/private-key patterns (never echoes secret values).

No network access, no active probing, read-only local filesystem analysis.
"""

from dataclasses import asdict, dataclass
from pathlib import Path
import argparse
import ast
import json
import os
import re
import sys

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per file cap to prevent memory exhaustion
SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}(?:\s|#|$)")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SECRET_PATTERNS = (
    ("secret.github_token", "high", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("secret.aws_access_key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret.private_key_header", "high", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
)
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _kw_is_const(call: ast.Call, name: str, expected: object) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is expected:
            return True
    return False


def audit_python_source(rel_path: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        line = getattr(node, "lineno", 1)
        if name in ("eval", "exec"):
            findings.append(Finding("py.dynamic_exec", "high", rel_path, line, f"avoid {name}() on untrusted input"))
        elif name in ("pickle.loads", "pickle.load"):
            findings.append(Finding("py.unsafe_pickle", "high", rel_path, line, f"{name}() can execute arbitrary code"))
        elif name == "yaml.load":
            has_safe = any(
                kw.arg == "Loader" and _call_name(kw.value).endswith(("SafeLoader", "CSafeLoader", "BaseLoader"))
                for kw in node.keywords
            )
            if not has_safe:
                findings.append(Finding("py.unsafe_yaml_load", "high", rel_path, line, "yaml.load() without SafeLoader"))
        elif name.startswith("subprocess.") and _kw_is_const(node, "shell", True):
            findings.append(Finding("py.subprocess_shell_true", "high", rel_path, line, f"{name}() with shell=True"))
        elif _kw_is_const(node, "verify", False):
            findings.append(Finding("py.tls_verify_false", "high", rel_path, line, "TLS certificate verification disabled (verify=False)"))
    return findings


def audit_workflow_source(rel_path: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    has_permissions = False
    for idx, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^permissions\s*:", line):
            has_permissions = True
            if "write-all" in stripped:
                findings.append(Finding("ci.overbroad_permissions", "high", rel_path, idx, "workflow grants write-all permissions"))
        if "pull_request_target" in stripped:
            findings.append(Finding("ci.pull_request_target", "high", rel_path, idx, "pull_request_target requires strict checkout isolation"))
        m = USES_RE.match(line)
        if m:
            ref = m.group(1)
            if not ref.startswith("./") and not ref.startswith("docker://") and not SHA_PIN_RE.search(line):
                findings.append(Finding("ci.unpinned_action", "medium", rel_path, idx, f"action not pinned to full 40-char commit SHA: {ref}"))
    if not has_permissions:
        findings.append(Finding("ci.missing_permissions", "medium", rel_path, 1, "workflow does not declare top-level least-privilege permissions"))
    return findings


def audit_systemd_source(rel_path: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    if "[Service]" not in source:
        return findings
    if not re.search(r"^\s*NoNewPrivileges\s*=\s*(?:true|yes)\s*$", source, re.MULTILINE | re.IGNORECASE):
        findings.append(Finding("systemd.missing_no_new_privileges", "medium", rel_path, 1, "systemd unit missing NoNewPrivileges=true"))
    if not re.search(r"^\s*UMask\s*=\s*0?0[67][67]\s*$", source, re.MULTILINE):
        findings.append(Finding("systemd.weak_or_missing_umask", "low", rel_path, 1, "systemd unit missing restrictive UMask (e.g. UMask=0077)"))
    return findings


def audit_secrets_source(rel_path: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        if "audit:ignore-secret" in line:
            continue
        for rule, sev, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(Finding(rule, sev, rel_path, idx, "potential secret pattern detected (value redacted)"))
    return findings


def audit_directory(root: str | Path, max_file_bytes: int = MAX_FILE_BYTES) -> list[Finding]:
    base = Path(os.path.realpath(root))
    findings: list[Finding] = []
    for path in sorted(base.rglob("*")):
        # Never follow symlinks (prevents crafted repos from reading files outside target tree).
        if path.is_symlink() or not path.is_file():
            continue
        rel_parts = path.relative_to(base).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        resolved = Path(os.path.realpath(path))
        try:
            resolved.relative_to(base)
        except ValueError:
            continue
        try:
            if resolved.stat().st_size > max_file_bytes:
                continue
            text = resolved.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = path.relative_to(base).as_posix()
        findings.extend(audit_secrets_source(rel, text))
        if path.suffix == ".py":
            findings.extend(audit_python_source(rel, text))
        elif len(rel_parts) >= 3 and rel_parts[0] == ".github" and rel_parts[1] == "workflows" and path.suffix in (".yml", ".yaml"):
            findings.extend(audit_workflow_source(rel, text))
        elif path.suffix == ".service":
            findings.extend(audit_systemd_source(rel, text))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only defensive static security audit.")
    parser.add_argument("target", nargs="?", default=".", help="Directory to scan (default: current directory)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("--fail-on", choices=("low", "medium", "high"), default=None,
                        help="Exit 1 if any finding meets or exceeds this severity")
    args = parser.parse_args(argv)

    findings = audit_directory(args.target)
    if args.as_json:
        print(json.dumps({"target": str(Path(args.target)), "count": len(findings),
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule} {f.path}:{f.line} - {f.message}")
        if not findings:
            print("OK: 0 findings")

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
