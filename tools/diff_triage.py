#!/usr/bin/env python3
"""Read-only git diff triage tool for defensive code review and public OSS audits.

Extracts recent diffs from a local git repository, filters out low-signal noise
(docs, tests, lockfiles), scores changed files by security-relevant path and
code signals, and emits a bounded top-N review bundle (Markdown or JSON) so
human reviewers and AI assistants can focus tokens on high-risk changes first.

Standard library only. No network access. Cross-platform (Linux / macOS / Windows).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_TIMEOUT_S = 20
DEFAULT_TOP_N = 5
DEFAULT_MAX_EXCERPT = 1800
MAX_DIFF_BYTES = 2 * 1024 * 1024

_REF_RE = re.compile(r"^[A-Za-z0-9._/~^@:+-]{1,128}$")
_SECRET_REDACT_RE = re.compile(
    r"((?:api[_-]?key|secret|token|password|passwd|bearer)\s*[:=]\s*['\"]?)([^\s'\",;]{6,})",
    re.I,
)

_NOISE_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|docs?|examples?|fixtures?|mocks?|benchmarks?|generated|openapi)/"
    r"|(?:^|/)(?:test_[^/]+|[^/]+_test\.[^/]+|[^/]+\.(?:test|spec)\.[^/]+)$"
    r"|\.(?:gen\.[^/]+|pb\.go|md|rst|txt|lock|png|jpg|jpeg|gif|svg|ico|pdf|csv|map)$"
    r"|(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock)$",
    re.I,
)

_COMMENT_LINE_RE = re.compile(r"^\s*(?://|#|/\*|\*|\*/|$)")

_PATH_SIGNALS: list[tuple[str, int, re.Pattern[str]]] = [
    ("auth_perm", 6, re.compile(r"(?:auth|perm|acl|role|rbac|guard|policy|oauth|jwt|session)", re.I)),
    ("crypto_sig", 6, re.compile(r"(?:sign|hmac|nonce|verify|crypto|key|wallet|vault|custody)", re.I)),
    ("funds_trade", 6, re.compile(r"(?:transfer|withdraw|deposit|balance|order|trade|margin|subaccount|escrow|mint|burn)", re.I)),
    ("contract_proxy", 6, re.compile(r"(?:proxy|upgrade|oracle|bridge|govern|stake|pool|router|swap)", re.I)),
    ("boundary_gw", 4, re.compile(r"(?:gateway|middleware|router|handler|api|rpc|webhook|admin)", re.I)),
]

_LINE_SIGNALS: list[tuple[str, int, re.Pattern[str]]] = [
    ("proxy_init", 5, re.compile(r"\b(?:delegatecall|selfdestruct|initialize|reinitializer|upgradeTo|implementation)\b")),
    ("access_ctrl", 4, re.compile(r"\b(?:onlyOwner|onlyRole|hasRole|requireAuth|is_admin|permission|authorize|bypass|allowlist|whitelist)\b", re.I)),
    ("sig_nonce", 4, re.compile(r"\b(?:ecrecover|permit|hmac|compare_digest|nonce|deadline|chainId|verify_signature)\b", re.I)),
    ("funds_math", 4, re.compile(r"\b(?:transferFrom|safeTransfer|withdraw|mint|burn|decimals|unchecked|overflow|round|precision|balance)\b", re.I)),
    ("exec_deser", 5, re.compile(r"\b(?:subprocess|os\.system|Popen|yaml\.load|marshal\.loads|__import__|importlib)\b")),
    ("path_net", 3, re.compile(r"\b(?:realpath|abspath|symlink|urlopen|redirect|ssrf|sql|cursor\.execute)\b", re.I)),
]


def _validate_ref(ref: str) -> str:
    if not isinstance(ref, str) or not ref or ref.startswith("-") or not _REF_RE.match(ref):
        raise ValueError(f"invalid git ref: {ref!r}")
    return ref


def _run_git(repo: Path, args: list[str], timeout: float = DEFAULT_TIMEOUT_S) -> str:
    cmd = ["git", "-C", str(repo), *args]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git failed ({proc.returncode}): {err[:300]}")
    raw = proc.stdout
    if len(raw) > MAX_DIFF_BYTES:
        raw = raw[:MAX_DIFF_BYTES]
    return raw.decode("utf-8", errors="replace")


def _parse_unified_diff(diff_text: str) -> dict[str, dict[str, object]]:
    files: dict[str, dict[str, object]] = {}
    current_path: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            current_path = parts[1].strip() if len(parts) == 2 else None
            if current_path and current_path not in files:
                files[current_path] = {"added": [], "deleted": [], "hunks": []}
            continue
        if current_path is None:
            continue
        entry = files[current_path]
        if line.startswith("+++ ") or line.startswith("--- ") or line.startswith("index "):
            continue
        if line.startswith("@@ "):
            entry["hunks"].append(line)  # type: ignore[union-attr]
        elif line.startswith("+"):
            entry["added"].append(line[1:])  # type: ignore[union-attr]
            entry["hunks"].append(line)  # type: ignore[union-attr]
        elif line.startswith("-"):
            entry["deleted"].append(line[1:])  # type: ignore[union-attr]
            entry["hunks"].append(line)  # type: ignore[union-attr]
    return files


def _redact(text: str) -> str:
    return _SECRET_REDACT_RE.sub(r"\1[REDACTED]", text)


def score_file(
    rel_path: str,
    added_lines: list[str],
    deleted_lines: list[str],
    hunk_lines: list[str],
    *,
    max_excerpt: int = DEFAULT_MAX_EXCERPT,
) -> dict[str, object]:
    score = 0
    matched: list[str] = []

    code_lines = [
        ln for ln in (added_lines + deleted_lines) if not _COMMENT_LINE_RE.match(ln)
    ]
    comment_only = bool(added_lines or deleted_lines) and not code_lines

    if comment_only:
        matched.append("comment_only")
    else:
        for name, weight, pat in _PATH_SIGNALS:
            if pat.search(rel_path):
                score += weight
                matched.append(f"path:{name}")

        changed_text = "\n".join(code_lines)
        for name, weight, pat in _LINE_SIGNALS:
            hits = len(pat.findall(changed_text))
            if hits:
                # Cap per-signal contribution so repetitive boilerplate does not dominate.
                score += weight + min(hits - 1, 3)
                matched.append(f"code:{name}({hits})")

        total_changed = len(code_lines)
        if total_changed > 0:
            score += min(3, 1 + total_changed // 25)

    excerpt = _redact("\n".join(hunk_lines))
    if len(excerpt) > max_excerpt:
        excerpt = excerpt[:max_excerpt] + "\n... [truncated]"

    return {
        "path": rel_path,
        "score": score,
        "signals": matched,
        "added_lines": len(added_lines),
        "deleted_lines": len(deleted_lines),
        "excerpt": excerpt,
    }


def triage_repo(
    repo_dir: str | os.PathLike[str],
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    *,
    top_n: int = DEFAULT_TOP_N,
    include_tests: bool = False,
    with_static_audit: bool = False,
    max_excerpt: int = DEFAULT_MAX_EXCERPT,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> dict[str, object]:
    repo = Path(repo_dir).resolve()
    if not repo.is_dir():
        raise ValueError(f"not a directory: {repo_dir}")
    base = _validate_ref(base_ref)
    head = _validate_ref(head_ref)
    if not (1 <= top_n <= 50):
        raise ValueError("top_n must be between 1 and 50")

    diff_text = _run_git(
        repo,
        ["diff", "--unified=1", "--no-color", "--no-ext-diff", f"{base}..{head}", "--"],
        timeout=timeout,
    )
    parsed = _parse_unified_diff(diff_text)

    findings_by_path: dict[str, list[dict[str, object]]] = {}
    if with_static_audit:
        from tools import static_audit

        if static_audit._boundary_supported():
            for f in static_audit.audit_directory(repo):
                if static_audit.is_gap(f):
                    continue
                norm = f.path.replace("\\", "/")
                findings_by_path.setdefault(norm, []).append(
                    {"severity": f.severity, "rule": f.rule, "line": f.line}
                )
        else:
            # Fallback for non-POSIX hosts (e.g. Windows): scan only changed
            # non-symlink files contained inside repo.
            for rel_path in parsed:
                cand_path = repo / rel_path
                if not cand_path.is_file() or cand_path.is_symlink():
                    continue
                resolved = cand_path.resolve()
                if not resolved.is_relative_to(repo):
                    continue
                if resolved.stat().st_size > static_audit.MAX_FILE_BYTES:
                    continue
                src = resolved.read_text(encoding="utf-8", errors="replace")
                file_findings = list(static_audit.audit_secrets_source(rel_path, src))
                if rel_path.endswith(".py"):
                    file_findings.extend(static_audit.audit_python_source(rel_path, src))
                if file_findings:
                    findings_by_path[rel_path.replace("\\", "/")] = [
                        {"severity": f.severity, "rule": f.rule, "line": f.line}
                        for f in file_findings
                    ]

    skipped_noise = 0
    scored: list[dict[str, object]] = []
    for rel_path, data in parsed.items():
        if not include_tests and _NOISE_PATH_RE.search(rel_path):
            skipped_noise += 1
            continue
        item = score_file(
            rel_path,
            data["added"],  # type: ignore[arg-type]
            data["deleted"],  # type: ignore[arg-type]
            data["hunks"],  # type: ignore[arg-type]
            max_excerpt=max_excerpt,
        )
        item["repo"] = repo.name
        if with_static_audit:
            matched_f = findings_by_path.get(rel_path.replace("\\", "/"), [])
            item["static_findings"] = matched_f[:10]
            if matched_f:
                boost = sum(6 if x["severity"] == "high" else 3 for x in matched_f)
                item["score"] = int(item["score"]) + min(boost, 12)
                item["signals"].append(f"static_audit({len(matched_f)})")  # type: ignore[union-attr]
        scored.append(item)

    scored.sort(key=lambda x: (-int(x["score"]), str(x["path"])))
    return {
        "repo": repo.name,
        "base": base,
        "head": head,
        "total_changed_files": len(parsed),
        "skipped_noise_files": skipped_noise,
        "candidates": scored[:top_n],
    }


def triage_repos(
    repo_dirs: list[str | os.PathLike[str]],
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    *,
    top_n: int = DEFAULT_TOP_N,
    include_tests: bool = False,
    with_static_audit: bool = False,
    max_excerpt: int = DEFAULT_MAX_EXCERPT,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> dict[str, object]:
    if not repo_dirs:
        raise ValueError("at least one repo is required")
    all_cands: list[dict[str, object]] = []
    total_changed = 0
    total_skipped = 0
    repo_names: list[str] = []
    for r in repo_dirs:
        rep = triage_repo(
            r,
            base_ref,
            head_ref,
            top_n=top_n,
            include_tests=include_tests,
            with_static_audit=with_static_audit,
            max_excerpt=max_excerpt,
            timeout=timeout,
        )
        repo_names.append(str(rep["repo"]))
        total_changed += int(rep["total_changed_files"])
        total_skipped += int(rep["skipped_noise_files"])
        all_cands.extend(rep["candidates"])  # type: ignore[arg-type]

    all_cands.sort(key=lambda x: (-int(x["score"]), str(x.get("repo", "")), str(x["path"])))
    return {
        "repos": repo_names,
        "base": _validate_ref(base_ref),
        "head": _validate_ref(head_ref),
        "total_changed_files": total_changed,
        "skipped_noise_files": total_skipped,
        "candidates": all_cands[:top_n],
    }


def format_markdown(report: dict[str, object]) -> str:
    repos = report.get("repos") or [report.get("repo", "")]
    lines = [
        f"# Diff Security Triage (`{report['base']}..{report['head']}`)",
        "",
        f"- Repos: {', '.join(str(r) for r in repos)}",  # type: ignore[union-attr]
        f"- Changed files: {report['total_changed_files']} (skipped noise: {report['skipped_noise_files']})",
        "",
    ]
    cands = report["candidates"]
    if not cands:
        lines.append("No non-noise changed files found.")
        return "\n".join(lines)
    lines.append("| Rank | Score | Repo / File | +/- | Signals |")
    lines.append("|---:|---:|---|---|---|")
    for idx, c in enumerate(cands, 1):  # type: ignore[arg-type]
        sigs = ", ".join(c["signals"]) if c["signals"] else "-"
        label = f"{c['repo']}:{c['path']}" if c.get("repo") else str(c["path"])
        lines.append(
            f"| {idx} | {c['score']} | `{label}` | +{c['added_lines']}/-{c['deleted_lines']} | {sigs} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Rank recent git diff files by security review priority (read-only)."
    )
    p.add_argument("repos", nargs="+", help="Path(s) to one or more local git repositories")
    p.add_argument("--base", default="HEAD~1", help="Base git ref (default: HEAD~1)")
    p.add_argument("--head", default="HEAD", help="Head git ref (default: HEAD)")
    p.add_argument("--top", type=int, default=DEFAULT_TOP_N, help="Max candidates to output (1-50)")
    p.add_argument("--include-tests", action="store_true", help="Include test/doc files")
    p.add_argument(
        "--with-static-audit",
        action="store_true",
        help="Also run static_audit.py and merge findings into candidate scores",
    )
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON bundle")
    args = p.parse_args(argv)

    try:
        if len(args.repos) == 1:
            report = triage_repo(
                args.repos[0],
                args.base,
                args.head,
                top_n=args.top,
                include_tests=args.include_tests,
                with_static_audit=args.with_static_audit,
            )
        else:
            report = triage_repos(
                args.repos,
                args.base,
                args.head,
                top_n=args.top,
                include_tests=args.include_tests,
                with_static_audit=args.with_static_audit,
            )
    except (ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
