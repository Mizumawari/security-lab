#!/usr/bin/env python3
"""Read-only git diff triage tool for defensive code review and public OSS audits.

Extracts recent diffs from one or more local git repositories (including deleted
files), filters out low-signal noise (docs, tests, lockfiles, generated code),
scores changed files by security-relevant path and code signals, optionally
merges findings from ``tools/static_audit.py`` (never silently dropping high
findings or coverage gaps), redacts common secret formats in guaranteed linear
time, and emits a bounded top-N review bundle (Markdown or JSON).

Standard library only. No network access. Cross-platform (Linux / macOS / Windows).
"""

from __future__ import annotations

import argparse
import importlib.util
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
MAX_GAPS_SHOWN = 20

_REF_RE = re.compile(r"^[A-Za-z0-9._/~^@:+-]{1,128}$")

# Linear-time (ReDoS-safe) secret redaction patterns applied BEFORE truncation.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----")
_URL_CRED_RE = re.compile(
    r"(https?://)([^/\s:@\"'<>]{1,128}):([^/\s@\"'<>]{1,256})@"
)
_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{8,})",
    re.I,
)
_KV_QUOTED_SECRET_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_]{0,24}(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)[A-Za-z0-9_]{0,16})(['"]?[ \t]*[:=][ \t]*)(?:"[^"\r\n]{1,256}"|'[^'\r\n]{1,256}')"""
)
_KV_SECRET_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_]{0,24}(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)[A-Za-z0-9_]{0,16})(['"]?[ \t]*[:=][ \t]*['"]?)([^\s'",;}{)\]]{6,})"""
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|sk-(?:proj-)?[A-Za-z0-9_-]{16,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|pk_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")\b"
)

_NOISE_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|__snapshots__|spec|docs?|examples?|fixtures?|mocks?|benchmarks?|generated|openapi|e2e|maestro|playwright|cypress|test[-_]?app|testdata)/"
    r"|(?:^|/)(?:test_[^/]+|[^/]+_test\.[^/]+|[^/]+\.(?:test|spec)\.[^/]+)$"
    r"|\.(?:gen\.[^/]+|pb\.go|md|rst|txt|lock|png|jpg|jpeg|gif|svg|ico|pdf|csv|map)$"
    r"|(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock)$",
    re.I,
)

_FEAT_COMMIT_RE = re.compile(r"^(?:feat(?:\([^)]*\))?:|add\b|implement\b|introduce\b)", re.I)
_FIX_HARDEN_COMMIT_RE = re.compile(
    r"^(?:fix(?:\([^)]*\))?:|sec(?:urity)?(?:\([^)]*\))?:|harden\b|patch\b|audit\b|chore(?:\([^)]*\))?:\s*harden\b)|\bharden(?:ing|ed)?\b",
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


def _load_static_audit():
    """Import sibling static_audit.py reliably regardless of current working directory."""
    try:
        from tools import static_audit  # type: ignore[import-not-found]
        return static_audit
    except ImportError:
        sibling = Path(__file__).resolve().with_name("static_audit.py")
        spec = importlib.util.spec_from_file_location("static_audit", sibling)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load static_audit from {sibling}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("static_audit", mod)
        spec.loader.exec_module(mod)
        return mod


def _validate_ref(ref: str) -> str:
    if (
        not isinstance(ref, str)
        or not ref
        or ref.startswith("-")
        or ".." in ref
        or not _REF_RE.match(ref)
    ):
        raise ValueError(f"invalid git ref: {ref!r}")
    return ref


def _run_git(
    repo: Path,
    args: list[str],
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = MAX_DIFF_BYTES,
) -> tuple[str, bool]:
    cmd = ["git", "-C", str(repo), "-c", "core.quotepath=false", *args]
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
    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
    return raw.decode("utf-8", errors="replace"), truncated


def _strip_diff_prefix(path_token: str, prefix: str) -> str:
    token = path_token.strip()
    if token.startswith('"') and token.endswith('"') and len(token) >= 2:
        token = token[1:-1]
    if token.startswith(prefix):
        token = token[len(prefix):]
    return token


def _extract_diff_git_path(header_line: str) -> str | None:
    """Extract path from `diff --git a/<p> b/<p>` (used when --no-renames is active)."""
    rest = header_line[len("diff --git "):].strip()
    if rest.startswith('"') and '" "' in rest:
        _, right = rest.split('" "', 1)
        return _strip_diff_prefix('"' + right, "b/")
    # With --no-renames, a/<p> and b/<p> have identical <p>, so split at midpoint.
    if rest.startswith("a/"):
        mid = len(rest) // 2
        if rest[mid : mid + 3] == " b/" and rest[2:mid] == rest[mid + 3 :]:
            return rest[2:mid]
    parts = rest.rsplit(" b/", 1)
    return parts[1].strip() if len(parts) == 2 else None


def _ensure_file_entry(
    files: dict[str, dict[str, object]], path: str
) -> dict[str, object]:
    if path not in files:
        files[path] = {
            "added": [],
            "deleted": [],
            "hunks": [],
            "deleted_file": False,
            "binary": False,
            "mode_change": False,
        }
    return files[path]


def _parse_unified_diff(diff_text: str) -> dict[str, dict[str, object]]:
    files: dict[str, dict[str, object]] = {}
    current_path: str | None = None
    header_path: str | None = None
    old_path: str | None = None
    in_header = False

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_path = None
            old_path = None
            header_path = _extract_diff_git_path(line)
            if header_path:
                _ensure_file_entry(files, header_path)
            in_header = True
            continue
        if in_header:
            if line.startswith(("old mode ", "new mode ")):
                if header_path:
                    _ensure_file_entry(files, header_path)["mode_change"] = True
                continue
            if line.startswith("deleted file mode "):
                if header_path:
                    _ensure_file_entry(files, header_path)["deleted_file"] = True
                continue
            if line.startswith("Binary files ") or line == "GIT binary patch":
                if header_path:
                    _ensure_file_entry(files, header_path)["binary"] = True
                in_header = False
                continue
            if line.startswith("--- "):
                raw_old = line[4:].strip()
                old_path = None if raw_old == "/dev/null" else _strip_diff_prefix(raw_old, "a/")
                continue
            if line.startswith("+++ "):
                raw_new = line[4:].strip()
                deleted_file = raw_new == "/dev/null"
                current_path = old_path if deleted_file else _strip_diff_prefix(raw_new, "b/")
                if current_path:
                    entry = _ensure_file_entry(files, current_path)
                    if deleted_file:
                        entry["deleted_file"] = True
                in_header = False
                continue
            continue
        if current_path is None:
            continue
        entry = files[current_path]
        if line.startswith("@@ "):
            entry["hunks"].append(line)  # type: ignore[union-attr]
        elif line.startswith("+"):
            entry["added"].append(line[1:])  # type: ignore[union-attr]
            entry["hunks"].append(line)  # type: ignore[union-attr]
        elif line.startswith("-"):
            entry["deleted"].append(line[1:])  # type: ignore[union-attr]
            entry["hunks"].append(line)  # type: ignore[union-attr]
    return files


def redact_secrets(text: str) -> str:
    """Redact private keys (PEM/PGP), URL creds, auth headers, KV secrets, and known tokens.

    Uses a single-pass line state machine for multi-line private key blocks and
    bounded/non-backtracking regexes so very long single lines (e.g. minified
    assets) run in linear time without catastrophic backtracking.
    """
    out_lines: list[str] = []
    in_key_block = False

    for line in text.splitlines():
        if in_key_block:
            if _PEM_END_RE.search(line):
                in_key_block = False
            continue
        if _PEM_BEGIN_RE.search(line):
            out_lines.append("[REDACTED_PRIVATE_KEY]")
            if not _PEM_END_RE.search(line):
                in_key_block = True
            continue

        s = _URL_CRED_RE.sub(r"\1[REDACTED_USER]:[REDACTED_PASS]@", line)
        s = _AUTH_SCHEME_RE.sub(r"\1 [REDACTED]", s)
        s = _KV_QUOTED_SECRET_RE.sub(r'\1\2"[REDACTED]"', s)
        s = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", s)
        s = _KNOWN_TOKEN_RE.sub("[REDACTED_TOKEN]", s)
        out_lines.append(s)

    return "\n".join(out_lines)


def _classify_commit_intent(subjects: list[str]) -> dict[str, object]:
    feat = 0
    fix_harden = 0
    other = 0
    for subj in subjects:
        s = subj.strip()
        if not s:
            continue
        if _FEAT_COMMIT_RE.search(s):
            feat += 1
        elif _FIX_HARDEN_COMMIT_RE.search(s):
            fix_harden += 1
        else:
            other += 1
    if fix_harden > 0 and (feat == 0 or (fix_harden >= 3 and fix_harden >= 2 * feat)):
        label = "hardening_heavy"
    elif feat > 0:
        label = "feature_active"
    else:
        label = "other"
    return {"label": label, "feat": feat, "fix_harden": fix_harden, "other": other}


def score_file(
    rel_path: str,
    added_lines: list[str],
    deleted_lines: list[str],
    hunk_lines: list[str],
    *,
    deleted_file: bool = False,
    binary: bool = False,
    mode_change: bool = False,
    max_excerpt: int = DEFAULT_MAX_EXCERPT,
) -> dict[str, object]:
    score = 0
    matched: list[str] = []

    added_code = [ln for ln in added_lines if not _COMMENT_LINE_RE.match(ln)]
    deleted_code = [ln for ln in deleted_lines if not _COMMENT_LINE_RE.match(ln)]
    comment_only = bool(added_lines or deleted_lines) and not (added_code or deleted_code)
    deletion_heavy = (
        not deleted_file
        and len(deleted_code) >= 5
        and len(deleted_code) >= 2 * max(1, len(added_code))
    )

    if deleted_file:
        matched.append("deleted_file")
    elif deletion_heavy:
        matched.append("deletion_heavy")
    if binary:
        matched.append("binary")
    if mode_change:
        matched.append("mode_change")

    if comment_only:
        matched.append("comment_only")
    else:
        for name, weight, pat in _PATH_SIGNALS:
            if pat.search(rel_path):
                score += weight
                matched.append(f"path:{name}")

        added_text = "\n".join(added_code)
        deleted_text = "\n".join(deleted_code)
        for name, weight, pat in _LINE_SIGNALS:
            add_hits = len(pat.findall(added_text))
            del_hits = len(pat.findall(deleted_text))
            if add_hits:
                # Cap per-signal contribution so repetitive boilerplate does not dominate.
                score += weight + min(add_hits - 1, 3)
                matched.append(f"code:{name}(+{add_hits})")
            elif del_hits:
                # Deleted-only code matches get reduced weight so removing legacy code
                # does not outrank newly added production attack surface.
                score += max(1, weight // 2)
                matched.append(f"del:{name}(-{del_hits})")

        if added_code:
            score += min(3, 1 + len(added_code) // 25)
        elif deleted_code or binary or mode_change:
            score += 1

    excerpt = redact_secrets("\n".join(hunk_lines))
    if len(excerpt) > max_excerpt:
        excerpt = excerpt[:max_excerpt] + "\n... [truncated]"

    return {
        "path": rel_path,
        "score": score,
        "signals": matched,
        "added_lines": len(added_lines),
        "deleted_lines": len(deleted_lines),
        "deleted_file": deleted_file,
        "binary": binary,
        "mode_change": mode_change,
        "excerpt": excerpt,
    }


def _collect_static_audit(
    repo: Path, changed_paths: set[str]
) -> tuple[dict[str, list[dict[str, object]]], list[dict[str, object]], str]:
    static_audit = _load_static_audit()

    findings_by_path: dict[str, list[dict[str, object]]] = {}
    gaps: list[dict[str, object]] = []

    if static_audit._boundary_supported():
        for f in static_audit.audit_directory(repo):
            rec = {
                "path": f.path.replace("\\", "/"),
                "severity": f.severity,
                "rule": f.rule,
                "line": f.line,
            }
            if static_audit.is_gap(f):
                gaps.append(rec)
            else:
                findings_by_path.setdefault(rec["path"], []).append(
                    {"severity": f.severity, "rule": f.rule, "line": f.line}
                )
        return findings_by_path, gaps, "full_repo"

    # Non-POSIX fallback (e.g. Windows): scan changed regular non-symlink files inside repo
    # using static_audit._scan_text and explicitly record the scope limitation.
    gaps.append(
        {"path": ".", "severity": "info", "rule": "gap:non-posix-changed-files-only", "line": 0}
    )
    for rel_path in sorted(changed_paths):
        norm = rel_path.replace("\\", "/")
        cand_path = repo / rel_path
        if cand_path.is_symlink():
            gaps.append({"path": norm, "severity": "info", "rule": "gap:symlink-skipped", "line": 0})
            continue
        if not cand_path.is_file():
            continue
        resolved = cand_path.resolve()
        if not resolved.is_relative_to(repo):
            gaps.append({"path": norm, "severity": "info", "rule": "gap:outside-root", "line": 0})
            continue
        if resolved.stat().st_size > static_audit.MAX_FILE_BYTES:
            gaps.append({"path": norm, "severity": "info", "rule": "gap:file-too-large", "line": 0})
            continue
        src = resolved.read_text(encoding="utf-8", errors="replace")
        rel_parts = tuple(p for p in norm.split("/") if p)
        file_findings = static_audit._scan_text(norm, rel_parts, src)
        for f in file_findings:
            rec = {"severity": f.severity, "rule": f.rule, "line": f.line}
            if static_audit.is_gap(f):
                gaps.append({"path": norm, **rec})
            else:
                findings_by_path.setdefault(norm, []).append(rec)
    return findings_by_path, gaps, "changed_files_only"


def triage_repo(
    repo_dir: str | os.PathLike[str],
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    *,
    top_n: int = DEFAULT_TOP_N,
    include_tests: bool = False,
    with_static_audit: bool = False,
    max_excerpt: int = DEFAULT_MAX_EXCERPT,
    max_diff_bytes: int = MAX_DIFF_BYTES,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> dict[str, object]:
    raw_repo = Path(repo_dir)
    if raw_repo.is_symlink() or not raw_repo.is_dir():
        raise ValueError(f"not a regular directory: {repo_dir}")
    repo = raw_repo.resolve()
    base = _validate_ref(base_ref)
    head = _validate_ref(head_ref)
    if not (1 <= top_n <= 50):
        raise ValueError("top_n must be between 1 and 50")

    diff_text, diff_truncated = _run_git(
        repo,
        ["diff", "--unified=1", "--no-color", "--no-ext-diff", "--no-renames", f"{base}..{head}", "--"],
        timeout=timeout,
        max_bytes=max_diff_bytes,
    )
    log_text, _ = _run_git(
        repo,
        ["log", "--format=%s", f"{base}..{head}"],
        timeout=timeout,
        max_bytes=65536,
    )
    commit_intent = _classify_commit_intent(log_text.splitlines())
    parsed = _parse_unified_diff(diff_text)

    findings_by_path: dict[str, list[dict[str, object]]] = {}
    audit_gaps: list[dict[str, object]] = []
    audit_scope = ""
    if with_static_audit:
        findings_by_path, audit_gaps, audit_scope = _collect_static_audit(repo, set(parsed.keys()))

    skipped_noise = 0
    scored: list[dict[str, object]] = []
    for rel_path, data in parsed.items():
        norm = rel_path.replace("\\", "/")
        matched_f = findings_by_path.get(norm, []) if with_static_audit else []
        has_high_finding = any(x["severity"] == "high" for x in matched_f)

        # Never silently skip a file that has a high-severity static_audit finding.
        if not include_tests and _NOISE_PATH_RE.search(norm) and not has_high_finding:
            skipped_noise += 1
            continue

        item = score_file(
            norm,
            data["added"],  # type: ignore[arg-type]
            data["deleted"],  # type: ignore[arg-type]
            data["hunks"],  # type: ignore[arg-type]
            deleted_file=bool(data.get("deleted_file", False)),
            binary=bool(data.get("binary", False)),
            mode_change=bool(data.get("mode_change", False)),
            max_excerpt=max_excerpt,
        )
        item["repo"] = repo.name
        if with_static_audit:
            high_f = [x for x in matched_f if x["severity"] == "high"]
            other_f = [x for x in matched_f if x["severity"] != "high"]
            kept = high_f + other_f[: max(0, 10 - len(high_f))]
            item["static_findings"] = kept
            if matched_f:
                boost = sum(6 if x["severity"] == "high" else 3 for x in matched_f)
                item["score"] = int(item["score"]) + min(boost, 18)
                item["signals"].append(  # type: ignore[union-attr]
                    f"static_audit(high={len(high_f)},total={len(matched_f)})"
                )
        scored.append(item)

    scored.sort(key=lambda x: (-int(x["score"]), str(x["path"])))
    total_static = sum(len(v) for v in findings_by_path.values())
    total_high = sum(1 for v in findings_by_path.values() for x in v if x["severity"] == "high")

    out: dict[str, object] = {
        "repo": repo.name,
        "base": base,
        "head": head,
        "commit_intent": commit_intent,
        "total_changed_files": len(parsed),
        "skipped_noise_files": skipped_noise,
        "diff_truncated": diff_truncated,
        "candidates": scored[:top_n],
    }
    if with_static_audit:
        out["static_audit_scope"] = audit_scope
        out["static_audit_total_findings"] = total_static
        out["static_audit_high_findings"] = total_high
        out["static_audit_gaps_total"] = len(audit_gaps)
        out["static_audit_gaps_truncated"] = len(audit_gaps) > MAX_GAPS_SHOWN
        out["static_audit_gaps"] = audit_gaps[:MAX_GAPS_SHOWN]
    return out


def triage_repos(
    repo_dirs: list[str | os.PathLike[str]],
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    *,
    top_n: int = DEFAULT_TOP_N,
    include_tests: bool = False,
    with_static_audit: bool = False,
    max_excerpt: int = DEFAULT_MAX_EXCERPT,
    max_diff_bytes: int = MAX_DIFF_BYTES,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> dict[str, object]:
    if not repo_dirs:
        raise ValueError("at least one repo is required")
    all_cands: list[dict[str, object]] = []
    total_changed = 0
    total_skipped = 0
    any_truncated = False
    total_static = 0
    total_high = 0
    total_gaps = 0
    any_gaps_truncated = False
    all_gaps: list[dict[str, object]] = []
    scopes: set[str] = set()
    repo_names: list[str] = []
    commit_intents: dict[str, object] = {}
    for r in repo_dirs:
        rep = triage_repo(
            r,
            base_ref,
            head_ref,
            top_n=top_n,
            include_tests=include_tests,
            with_static_audit=with_static_audit,
            max_excerpt=max_excerpt,
            max_diff_bytes=max_diff_bytes,
            timeout=timeout,
        )
        repo_names.append(str(rep["repo"]))
        commit_intents[str(rep["repo"])] = rep.get("commit_intent", {})
        total_changed += int(rep["total_changed_files"])
        total_skipped += int(rep["skipped_noise_files"])
        any_truncated = any_truncated or bool(rep["diff_truncated"])
        if with_static_audit:
            scopes.add(str(rep.get("static_audit_scope", "")))
            total_static += int(rep.get("static_audit_total_findings", 0))
            total_high += int(rep.get("static_audit_high_findings", 0))
            total_gaps += int(rep.get("static_audit_gaps_total", 0))
            any_gaps_truncated = any_gaps_truncated or bool(rep.get("static_audit_gaps_truncated", False))
            all_gaps.extend(rep.get("static_audit_gaps", []))  # type: ignore[arg-type]
        all_cands.extend(rep["candidates"])  # type: ignore[arg-type]

    all_cands.sort(key=lambda x: (-int(x["score"]), str(x.get("repo", "")), str(x["path"])))
    out: dict[str, object] = {
        "repos": repo_names,
        "base": _validate_ref(base_ref),
        "head": _validate_ref(head_ref),
        "commit_intents": commit_intents,
        "total_changed_files": total_changed,
        "skipped_noise_files": total_skipped,
        "diff_truncated": any_truncated,
        "candidates": all_cands[:top_n],
    }
    if with_static_audit:
        out["static_audit_scope"] = next(iter(scopes)) if len(scopes) == 1 else "mixed"
        out["static_audit_total_findings"] = total_static
        out["static_audit_high_findings"] = total_high
        out["static_audit_gaps_total"] = total_gaps
        out["static_audit_gaps_truncated"] = any_gaps_truncated or len(all_gaps) > MAX_GAPS_SHOWN
        out["static_audit_gaps"] = all_gaps[:MAX_GAPS_SHOWN]
    return out


def format_markdown(report: dict[str, object]) -> str:
    repos = report.get("repos") or [report.get("repo", "")]
    lines = [
        f"# Diff Security Triage (`{report['base']}..{report['head']}`)",
        "",
        f"- Repos: {', '.join(str(r) for r in repos)}",  # type: ignore[union-attr]
        f"- Changed files: {report['total_changed_files']} (skipped noise: {report['skipped_noise_files']})",
    ]
    if "commit_intents" in report and isinstance(report["commit_intents"], dict):
        parts = []
        for rname, info in report["commit_intents"].items():
            if isinstance(info, dict):
                parts.append(
                    f"{rname}={info.get('label', 'other')}"
                    f"(feat={info.get('feat', 0)},fix_harden={info.get('fix_harden', 0)},other={info.get('other', 0)})"
                )
        if parts:
            lines.append(f"- Commit intent: {', '.join(parts)}")
    elif "commit_intent" in report and isinstance(report["commit_intent"], dict):
        info = report["commit_intent"]
        lines.append(
            f"- Commit intent: {info.get('label', 'other')} "
            f"(feat={info.get('feat', 0)}, fix_harden={info.get('fix_harden', 0)}, other={info.get('other', 0)})"
        )
    if report.get("diff_truncated"):
        lines.append("- WARNING: diff output exceeded byte cap and was truncated.")
    if "static_audit_total_findings" in report:
        gaps_note = f"gaps={report.get('static_audit_gaps_total', 0)}"
        if report.get("static_audit_gaps_truncated"):
            gaps_note += " [truncated]"
        scope_note = f"scope={report.get('static_audit_scope', 'unknown')}"
        lines.append(
            f"- static_audit: {report['static_audit_total_findings']} findings "
            f"(high={report['static_audit_high_findings']}, {gaps_note}, {scope_note})"
        )
    lines.append("")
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
