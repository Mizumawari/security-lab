"""Defensive static security linter for repositories (read-only, stdlib only).

Scans Python source (via AST), GitHub Actions workflows, systemd unit files, and
text files for common defensive hygiene gaps:
  - Python AST: eval/exec, subprocess(..., shell=True), pickle.loads/load,
    yaml.load without SafeLoader, verify=False in HTTP calls; always-shell
    functions with a non-literal command, unverified ssl contexts,
    tempfile.mktemp, world-writable chmod constants, tarfile extract without
    filter=, requests.* without timeout=.
  - GitHub Actions: unpinned `uses:` actions (missing 40-char SHA), missing or
    overbroad `permissions:`, `pull_request_target` trigger, untrusted event
    fields interpolated into `run:` scripts, `secrets: inherit`.
  - systemd units: missing `NoNewPrivileges=true` or `UMask=0077`.
  - Shell scripts / Dockerfiles / workflows: curl|wget output piped into a shell.
  - Secret hygiene: common token/private-key patterns (never echoes secret values).
  The full rule list with scope limits is the README rule table (kept in sync by tests).

Threat model and what is (and is not) guaranteed -- see README "監査範囲の境界":
  The intended use is auditing a static checkout that nobody modifies while the
  audit runs.

  Root exception: the target path given by the caller is resolved ONCE with
  os.path.realpath() and then opened. Symlinks in that path -- including the
  final component -- ARE followed; the no-follow rules below apply only to
  entries beneath the resolved root.

  Beneath the root, under the static-checkout assumption, every file that is
  read was reached through a chain of directory file descriptors, each opened
  relative to its parent (dir_fd) one name at a time with O_NOFOLLOW, so
  symlinks are never followed and `..` is never used. Every directory and
  regular file whose lstat st_dev differs from the root's st_dev is reported as
  audit.other_filesystem and not entered/read (special files and symlinks are
  never opened, so the check does not apply to them). Bind mounts within the
  same filesystem share st_dev and are NOT detected.

  This is NOT a guarantee against a local attacker who renames or swaps
  entries while the audit is running (TOCTOU). Each opened entry's fstat is
  compared with the lstat taken before opening (st_dev, st_ino); a mismatch is
  reported as a gap and the entry is not read or traversed, but this only
  catches some races and is detection, not prevention.

  Anything that could not be audited is reported as an `audit.*` gap finding
  (severity low, except audit.suppressed_secret) instead of being skipped
  silently. `--strict` exits 3 when any gap exists; the `--fail-on` severity
  gate is checked first and exits 1 if it trips. Gaps include: files over the
  size cap (not scanned, so the presence of secrets is UNKNOWN), special files
  (FIFO/device/socket), hard-linked files (st_nlink > 1; never read), size or
  identity changes during the scan, unreadable entries (including failed
  open/fstat/list/read), other filesystems, excessive depth, unparsable Python,
  missing OS support for the dir_fd traversal (then nothing is read and the
  whole tree is reported as a gap), and secret-pattern matches on lines the
  target marked `audit:ignore-secret` (the target's own claim is not trusted by
  default; the gap keeps the matched rule's severity). Policy exclusions are NOT
  gaps: symlinks (never read, listed), SKIP_DIRS names (never entered), and --
  only with the explicit `--trust-suppressions` opt-in -- marked lines (listed).
  Failure to open or fstat the root itself is an error (CLI exit 2), not a gap.

No network access, no active probing, read-only local filesystem analysis.
"""
from dataclasses import asdict, dataclass, field
from pathlib import Path
import argparse
import ast
import errno
import json
import os
import re
import stat
import sys

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per file cap; larger files are reported as audit.file_too_large, not read
SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}(?:\s|#|$)")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SECRET_PATTERNS = (
    ("secret.github_token", "high", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("secret.aws_access_key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret.private_key_header", "high", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    # Added 2026-12-18: fixed, vendor-documented prefixes only (no entropy heuristics).
    ("secret.encrypted_or_pgp_private_key", "high",
     re.compile(r"-----BEGIN (?:ENCRYPTED PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----")),
    ("secret.github_fine_grained_pat", "high", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("secret.slack_token", "high", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("secret.stripe_live_key", "high", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b")),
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


# Functions that always run their argument through a shell (no shell= switch).
SHELL_FUNCS = frozenset({"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                         "asyncio.create_subprocess_shell"})
REQUESTS_FUNCS = frozenset(f"requests.{m}" for m in ("get", "post", "put", "patch", "delete", "head",
                                                     "options", "request"))
TARFILE_OPENERS = frozenset({"tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open"})
UNVERIFIED_TLS_FUNCS = frozenset({"ssl._create_unverified_context", "ssl._create_stdlib_context"})


def _has_kw(call: ast.Call, name: str) -> bool:
    return any(kw.arg == name for kw in call.keywords)


def _has_star_kwargs(call: ast.Call) -> bool:
    return any(kw.arg is None for kw in call.keywords)


def _arg(call: ast.Call, pos: int, *names: str) -> ast.AST | None:
    if len(call.args) > pos and not any(isinstance(a, ast.Starred) for a in call.args[:pos + 1]):
        return call.args[pos]
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    return None


def _is_cert_none(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value.upper() in ("CERT_NONE", "NONE")
    return _call_name(node).split(".")[-1] == "CERT_NONE"


def _tarfile_names(tree: ast.AST) -> set[str]:
    """Names that are ONLY ever bound to tarfile.open(...) in this module.

    A name with any other binding anywhere (assignment, with/for target, function
    argument, import, ...) is dropped, so a reused name cannot turn a zipfile
    object into a finding (no flow analysis: conservative, may miss cases).
    """
    tar: set[str] = set()
    other: set[str] = set()

    def bind(target: ast.AST, is_tar: bool) -> None:
        for n in ast.walk(target):
            if isinstance(n, ast.Name):
                (tar if is_tar and n is target else other).add(n.id)

    def opens_tar(value: ast.AST | None) -> bool:
        return isinstance(value, ast.Call) and _call_name(value.func) in TARFILE_OPENERS

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                bind(t, opens_tar(node.value))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            bind(node.target, isinstance(node, ast.AnnAssign) and opens_tar(node.value))
        elif isinstance(node, ast.NamedExpr):
            bind(node.target, opens_tar(node.value))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    bind(item.optional_vars, opens_tar(item.context_expr))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            bind(node.target, False)
        elif isinstance(node, ast.arg):
            other.add(node.arg)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            other.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            other.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            other.update(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            other.add(node.name)
    return tar - other


def _audit_python_extra(rel_path: str, node: ast.AST, tar_names: set[str]) -> list[Finding]:
    """Rules added 2026-12-18. Independent of the original elif chain (a call may hit both)."""
    out: list[Finding] = []
    line = getattr(node, "lineno", 1)
    if isinstance(node, ast.Assign):
        for t in node.targets:
            if not isinstance(t, ast.Attribute):
                continue
            if t.attr == "check_hostname" and isinstance(node.value, ast.Constant) and node.value.value is False:
                out.append(Finding("py.tls_unverified_context", "high", rel_path, line,
                                   "TLS hostname check disabled (check_hostname = False)"))
            elif t.attr == "verify_mode" and _is_cert_none(node.value):
                out.append(Finding("py.tls_unverified_context", "high", rel_path, line,
                                   "TLS certificate verification disabled (verify_mode = CERT_NONE)"))
        return out
    if not isinstance(node, ast.Call):
        return out
    name = _call_name(node.func)
    if name in UNVERIFIED_TLS_FUNCS:
        out.append(Finding("py.tls_unverified_context", "high", rel_path, line,
                           f"{name}() creates a context without certificate verification"))
    elif any(kw.arg == "cert_reqs" and _is_cert_none(kw.value) for kw in node.keywords):
        out.append(Finding("py.tls_unverified_context", "high", rel_path, line,
                           "TLS certificate verification disabled (cert_reqs=CERT_NONE)"))
    if name in SHELL_FUNCS:
        cmd = _arg(node, 0, "command", "cmd")
        if not (isinstance(cmd, ast.Constant) and isinstance(cmd.value, str)):
            out.append(Finding("py.shell_exec_nonliteral", "high", rel_path, line,
                               f"{name}() runs a non-literal command through a shell"))
    elif name == "tempfile.mktemp":
        out.append(Finding("py.insecure_mktemp", "medium", rel_path, line,
                           "tempfile.mktemp() is race-prone; use mkstemp()/NamedTemporaryFile()"))
    elif name in REQUESTS_FUNCS and not _has_kw(node, "timeout") and not _has_star_kwargs(node):
        out.append(Finding("py.requests_no_timeout", "low", rel_path, line,
                           f"{name}() without timeout= can wait forever"))
    elif name in ("os.chmod", "os.fchmod", "os.lchmod") or (
            isinstance(node.func, ast.Attribute) and node.func.attr == "chmod"):
        if name in ("os.chmod", "os.fchmod", "os.lchmod"):
            mode = _arg(node, 1, "mode")  # args[0] may be an int fd: never read it as a mode
        else:  # Path.chmod(mode) / SFTP-style obj.chmod(path, mode)
            mode = next((a for a in node.args[:2] if isinstance(a, ast.Constant) and type(a.value) is int),
                        _arg(node, 99, "mode"))
        if isinstance(mode, ast.Constant) and type(mode.value) is int and mode.value & 0o002:
            out.append(Finding("py.world_writable_chmod", "medium", rel_path, line,
                               f"{name}() grants write permission to others (mode {mode.value:#o})"))
    elif isinstance(node.func, ast.Attribute) and node.func.attr in ("extractall", "extract"):
        recv = node.func.value
        is_tar = ((isinstance(recv, ast.Name) and recv.id in tar_names)
                  or (isinstance(recv, ast.Call) and _call_name(recv.func) in TARFILE_OPENERS))
        if is_tar and not _has_kw(node, "filter") and not _has_star_kwargs(node):
            out.append(Finding("py.tarfile_extract_no_filter", "medium", rel_path, line,
                               f"tarfile {node.func.attr}() without filter= (path traversal; use filter='data')"))
    return out


def audit_python_source(rel_path: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except (SyntaxError, ValueError):  # ValueError: NUL bytes on Python 3.11
        findings.append(Finding("audit.not_parsed", "low", rel_path, 1,
                                "Python source could not be parsed; py.* rules not applied"))
        return findings

    tar_names = _tarfile_names(tree)
    for node in ast.walk(tree):
        findings.extend(_audit_python_extra(rel_path, node, tar_names))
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
    findings.extend(_audit_workflow_extra(rel_path, source))
    return findings


# Attacker-controllable event fields (GitHub's "script injection" guidance). Only
# interpolation INSIDE a `run:` script is reported; the same value passed through
# `env:` and read as "$VAR" is the recommended fix and is not reported.
UNTRUSTED_CONTEXT_RE = re.compile(
    r"\$\{\{[^}]*?\b("
    r"github\.head_ref"
    r"|github\.event\.(?:[\w*-]+\.)*(?:title|display_title|body|message|page_name|head_branch)"
    r"|github\.event\.(?:[\w*-]+\.)*(?:author|committer)\.(?:name|email)"
    r"|github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)"
    r")\b")
RUN_KEY_RE = re.compile(r"^(\s*(?:-\s+)?)run\s*:(.*)$")
SECRETS_INHERIT_RE = re.compile(r"^\s*secrets\s*:\s*inherit\s*(?:#.*)?$")


def _run_script_lines(source: str):
    """Yield (line_no, text) for every line that is part of a `run:` script value."""
    lines = source.splitlines()
    i = 0
    while i < len(lines):
        m = RUN_KEY_RE.match(lines[i])
        if not m:
            i += 1
            continue
        key_col = len(m.group(1))
        value = m.group(2).strip()
        i += 1
        if not value.startswith(("|", ">")):
            yield i, m.group(2)  # inline scalar on the key line
            continue
        while i < len(lines) and (not lines[i].strip() or
                                  len(lines[i]) - len(lines[i].lstrip(" ")) > key_col):
            yield i + 1, lines[i]  # block scalar body: shell comments are still expanded by Actions
            i += 1


def _audit_workflow_extra(rel_path: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, text in _run_script_lines(source):
        m = UNTRUSTED_CONTEXT_RE.search(text)
        if m:
            findings.append(Finding("ci.script_injection", "high", rel_path, idx,
                                    f"untrusted ${{{{ {m.group(1)} }}}} interpolated into a run: script; "
                                    "pass it via env: and quote \"$VAR\""))
    for idx, line in enumerate(source.splitlines(), start=1):
        if SECRETS_INHERIT_RE.match(line):
            findings.append(Finding("ci.secrets_inherit", "low", rel_path, idx,
                                    "reusable workflow call passes every secret (secrets: inherit)"))
    findings.extend(audit_pipe_to_shell(rel_path, source))
    return findings


PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|;&#]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:ba|z|da|k)?sh\s+(?:-\S+\s+)*(?:<\(|[\"']?\$\()\s*(?:curl|wget)\b")


def audit_pipe_to_shell(rel_path: str, source: str) -> list[Finding]:
    """Remote script piped straight into a shell (no pinned version or checksum in between)."""
    findings: list[Finding] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue  # shell/Dockerfile/YAML comment: not executed
        if PIPE_TO_SHELL_RE.search(line):
            findings.append(Finding("shell.pipe_to_shell", "medium", rel_path, idx,
                                    "downloaded script executed directly by a shell; pin and verify a checksum first"))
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


SUPPRESS_MARKER = "audit:ignore-secret"


def audit_secrets_source(rel_path: str, source: str, trust_suppressions: bool = False,
                         trusted: list[str] | None = None) -> list[Finding]:
    """Secret-pattern findings for one file (values are never echoed).

    A line carrying SUPPRESS_MARKER is a claim made by the audited target itself,
    so by default it is NOT trusted: a pattern match on such a line is reported as
    the coverage gap `audit.suppressed_secret`, keeping the severity of the
    strongest matched rule (so marking a line never makes the result weaker than
    not marking it). Only with trust_suppressions=True (the auditor's explicit
    opt-in, CLI `--trust-suppressions`) is the line skipped; it is then recorded
    as "rel_path:line" in `trusted` (if given), never silently dropped.
    """
    findings: list[Finding] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        matched = [(rule, sev) for rule, sev, pat in SECRET_PATTERNS if pat.search(line)]
        if not matched:
            continue
        if SUPPRESS_MARKER in line:
            if trust_suppressions:
                if trusted is not None:
                    trusted.append(f"{rel_path}:{idx}")
                continue
            sev = max((s for _r, s in matched), key=SEVERITY_RANK.__getitem__)
            findings.append(Finding("audit.suppressed_secret", sev, rel_path, idx,
                                    f"{', '.join(r for r, _s in matched)} match on a line marked {SUPPRESS_MARKER}; "
                                    "target-side suppression not trusted by default, not verified (value redacted)"))
            continue
        for rule, sev in matched:
            findings.append(Finding(rule, sev, rel_path, idx, "potential secret pattern detected (value redacted)"))
    return findings


# --- Coverage gaps ("unaudited") -------------------------------------------------
# Every rule below means "this part of the tree was NOT (fully) audited". They are
# independent of severity: `--strict` fails on any of them. All are severity low
# except audit.suppressed_secret, which keeps the matched secret rule's severity.
GAP_RULES = frozenset({
    "audit.file_too_large",        # over the cap: not scanned, secrets unknown
    "audit.special_file",          # FIFO / char or block device / socket
    "audit.hardlink",              # regular file with st_nlink > 1: never read
    "audit.changed_during_scan",   # lstat/fstat identity mismatch
    "audit.size_mismatch",         # bytes read != fstat size (file changed)
    "audit.unreadable",            # open/fstat/list/read failed (incl. ELOOP)
    "audit.other_filesystem",      # dir or regular file on a different st_dev: not entered/read
    "audit.too_deep",              # directory nesting over MAX_DEPTH
    "audit.not_parsed",            # Python source not parsable: py.* not applied
    "audit.boundary_unsupported",  # OS lacks dir_fd/O_NOFOLLOW: nothing read
    "audit.suppressed_secret",     # secret match on a target-suppressed line (not trusted by default)
})
MAX_DEPTH = 128
_READ_CHUNK = 64 * 1024


def is_gap(f: "Finding") -> bool:
    return f.rule in GAP_RULES


@dataclass
class AuditResult:
    findings: list[Finding]
    skipped_symlinks: list[str]
    trusted_suppressions: list[str] = field(default_factory=list)

    @property
    def gaps(self) -> list[Finding]:
        return [f for f in self.findings if is_gap(f)]


# Thin wrappers around the OS calls so tests can observe or perturb each step.
def _open_at(name: str, flags: int, dir_fd: int) -> int:
    return os.open(name, flags, dir_fd=dir_fd)


def _lstat_at(name: str, dir_fd: int) -> os.stat_result:
    return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)


def _fstat(fd: int) -> os.stat_result:
    return os.fstat(fd)


def _list_dir(dir_fd: int) -> list[str]:
    with os.scandir(dir_fd) as it:
        return sorted(entry.name for entry in it)


def _boundary_supported() -> bool:
    return (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and os.scandir in os.supports_fd
    )


def _file_flags() -> int:
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


def _dir_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _read_bounded(fd: int, limit: int) -> bytes:
    """Read at most `limit` bytes from fd, whatever the file size claims to be."""
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = os.read(fd, min(remaining, _READ_CHUNK))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _scan_text(rel: str, rel_parts: tuple[str, ...], text: str, trust_suppressions: bool = False,
               trusted: list[str] | None = None) -> list[Finding]:
    findings = audit_secrets_source(rel, text, trust_suppressions, trusted)
    name = rel_parts[-1]
    if name.endswith(".py"):
        findings.extend(audit_python_source(rel, text))
    elif (len(rel_parts) >= 3 and rel_parts[0] == ".github" and rel_parts[1] == "workflows"
          and name.endswith((".yml", ".yaml"))):
        findings.extend(audit_workflow_source(rel, text))
    elif name.endswith(".service"):
        findings.extend(audit_systemd_source(rel, text))
    elif name.endswith((".sh", ".bash")) or name == "Dockerfile" or name.startswith("Dockerfile.") \
            or name.endswith((".dockerfile", ".Dockerfile")):
        findings.extend(audit_pipe_to_shell(rel, text))
    return findings


class _Walker:
    def __init__(self, max_file_bytes: int, trust_suppressions: bool = False):
        self.cap = max_file_bytes
        self.trust_suppressions = trust_suppressions
        self.findings: list[Finding] = []
        self.skipped_symlinks: list[str] = []
        self.trusted_suppressions: list[str] = []

    def gap(self, rule: str, rel: str, message: str) -> None:
        self.findings.append(Finding(rule, "low", rel, 1, message))

    def walk(self, dir_fd: int, parts: tuple[str, ...], dev: int) -> None:
        here = "/".join(parts) or "."
        try:
            names = _list_dir(dir_fd)
        except OSError as e:
            self.gap("audit.unreadable", here, f"directory could not be listed ({_errname(e)}); not scanned")
            return
        for name in names:
            if name in SKIP_DIRS:
                continue  # pruned by name: never stat'ed, opened or listed
            child = parts + (name,)
            rel = "/".join(child)
            try:
                lst = _lstat_at(name, dir_fd)
            except OSError as e:
                self.gap("audit.unreadable", rel, f"lstat failed ({_errname(e)}); not scanned")
                continue
            mode = lst.st_mode
            if stat.S_ISLNK(mode):
                self.skipped_symlinks.append(rel)  # policy: never followed, never read
            elif (stat.S_ISDIR(mode) or stat.S_ISREG(mode)) and lst.st_dev != dev:
                self.gap("audit.other_filesystem", rel,
                         f"{'directory' if stat.S_ISDIR(mode) else 'file'} on another filesystem; not entered or read")
            elif stat.S_ISDIR(mode):
                self._enter_dir(name, dir_fd, child, lst, dev)
            elif stat.S_ISREG(mode):
                self._audit_file(name, dir_fd, child, lst)
            else:
                self.gap("audit.special_file", rel, "special file (FIFO/device/socket); not opened")

    def _enter_dir(self, name: str, dir_fd: int, parts: tuple[str, ...],
                   lst: os.stat_result, dev: int) -> None:
        rel = "/".join(parts)
        if len(parts) > MAX_DEPTH:
            self.gap("audit.too_deep", rel, f"nesting deeper than {MAX_DEPTH}; not scanned")
            return
        try:
            fd = _open_at(name, _dir_flags(), dir_fd)
        except OSError as e:
            self.gap("audit.unreadable", rel, f"directory open failed ({_errname(e)}); not scanned")
            return
        try:
            try:
                st = _fstat(fd)
            except OSError as e:
                self.gap("audit.unreadable", rel, f"directory fstat failed ({_errname(e)}); not scanned")
                return
            if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                self.gap("audit.changed_during_scan", rel, "directory changed between lstat and open; not scanned")
                return
            self.walk(fd, parts, dev)
        finally:
            os.close(fd)

    def _audit_file(self, name: str, dir_fd: int, parts: tuple[str, ...], lst: os.stat_result) -> None:
        rel = "/".join(parts)
        try:
            fd = _open_at(name, _file_flags(), dir_fd)
        except OSError as e:
            self.gap("audit.unreadable", rel, f"open failed ({_errname(e)}); not scanned")
            return
        try:
            st = _fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                self.gap("audit.special_file", rel, "not a regular file when opened; not read")
                return
            if (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                self.gap("audit.changed_during_scan", rel, "file changed between lstat and open; not read")
                return
            if st.st_nlink > 1:
                self.gap("audit.hardlink", rel, f"hard-linked file (st_nlink={st.st_nlink}); not read")
                return
            if st.st_size > self.cap:
                self.gap("audit.file_too_large", rel, f"file exceeds {self.cap} bytes; not scanned (secrets unknown)")
                return
            data = _read_bounded(fd, self.cap + 1)  # cap+1 detects growth past the cap
        except OSError as e:
            self.gap("audit.unreadable", rel, f"read failed ({_errname(e)}); not scanned")
            return
        finally:
            os.close(fd)
        if len(data) > self.cap:
            self.gap("audit.file_too_large", rel, f"file grew past {self.cap} bytes while reading; not scanned (secrets unknown)")
            return
        if len(data) != st.st_size:
            self.gap("audit.size_mismatch", rel,
                     f"read {len(data)} bytes but fstat reported {st.st_size}; result may be incomplete")
        # Secret patterns are ASCII, so undecodable bytes must not hide them.
        self.findings.extend(_scan_text(rel, parts, data.decode("utf-8", errors="replace"),
                                       self.trust_suppressions, self.trusted_suppressions))


def _errname(e: OSError) -> str:
    return errno.errorcode.get(e.errno or 0, "error")


def audit_tree(root: str | Path, max_file_bytes: int = MAX_FILE_BYTES,
               trust_suppressions: bool = False) -> AuditResult:
    """Audit files under root; see the module docstring for the boundary contract."""
    walker = _Walker(max_file_bytes, trust_suppressions)
    if not _boundary_supported():
        walker.gap("audit.boundary_unsupported", ".",
                   "OS lacks dir_fd/O_NOFOLLOW support; nothing was read (no weaker fallback)")
        return AuditResult(walker.findings, walker.skipped_symlinks, walker.trusted_suppressions)
    # Root exception (documented above): symlinks in the target path are followed here, once.
    base = os.path.realpath(root)
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    try:
        walker.walk(fd, (), _fstat(fd).st_dev)
    finally:
        os.close(fd)
    return AuditResult(walker.findings, walker.skipped_symlinks, walker.trusted_suppressions)


def audit_directory(root: str | Path, max_file_bytes: int = MAX_FILE_BYTES) -> list[Finding]:
    """Findings (including `audit.*` coverage gaps) for root. See audit_tree."""
    return audit_tree(root, max_file_bytes).findings


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _display(s: str) -> str:
    """Make a path safe for one-line terminal output (no control chars, no surrogates)."""
    s = s.encode("utf-8", "backslashreplace").decode("utf-8")
    return _CTRL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", s)


EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNAUDITED = 0, 1, 2, 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only defensive static security audit.")
    parser.add_argument("target", nargs="?", default=".", help="Directory to scan (default: current directory)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("--fail-on", choices=("low", "medium", "high"), default=None,
                        help="Exit 1 if any finding meets or exceeds this severity")
    parser.add_argument("--strict", action="store_true",
                        help="Exit 3 if anything could not be audited (audit.* gaps) and the --fail-on gate "
                             "did not already exit 1")
    parser.add_argument("--trust-suppressions", action="store_true",
                        help=f"Honor the target's own '{SUPPRESS_MARKER}' markers (skip those lines). Default: not "
                             "trusted; matches on marked lines are reported as audit.suppressed_secret gaps")
    args = parser.parse_args(argv)

    try:
        result = audit_tree(args.target, trust_suppressions=args.trust_suppressions)
    except OSError as e:
        print(f"error: cannot open target directory ({_errname(e)})", file=sys.stderr)
        return EXIT_USAGE
    findings, gaps = result.findings, result.gaps
    if args.as_json:
        print(json.dumps({"target": str(Path(args.target)), "count": len(findings),
                          "findings": [asdict(f) for f in findings],
                          "unaudited_count": len(gaps), "coverage_complete": not gaps,
                          "skipped_symlinks": result.skipped_symlinks,
                          "suppressions_trusted": args.trust_suppressions,
                          "trusted_suppressions": result.trusted_suppressions}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule} {_display(f.path)}:{f.line} - {f.message}")
        if not findings:
            print("OK: 0 findings")
        if gaps:
            print(f"COVERAGE: {len(gaps)} entr{'y' if len(gaps) == 1 else 'ies'} NOT audited (audit.* above)")
        if result.skipped_symlinks:
            print(f"NOTE: {len(result.skipped_symlinks)} symlink(s) skipped by policy (not followed)")
        if result.trusted_suppressions:
            print(f"NOTE: {len(result.trusted_suppressions)} secret match(es) suppressed by target markers "
                  "(--trust-suppressions): " + ", ".join(_display(t) for t in result.trusted_suppressions))

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
            return EXIT_FINDINGS
    if args.strict and gaps:
        return EXIT_UNAUDITED
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
