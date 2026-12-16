"""Does the test suite notice when a fix is undone? (read-only on the original tree)

A security fix is only protected if some test fails when the fix is reverted.
This tool copies a project to a temporary directory, applies one textual
"revert" (replace an exact snippet that occurs exactly once), and runs the
test command on both the untouched copy and the mutated copy.

  detected          tests pass on the original and fail on the mutation
  vacuous           tests pass on both: the suite does not protect the fix
  baseline-failing  tests already fail on the original: no conclusion

Only `detected` exits 0. The command is run without a shell, in a fresh copy,
with a timeout. Example (lab 02's realpath fix):

  python3 tools/mutation_check.py . --file path_boundary.py \\
      --find "os.path.realpath(base / user_path)" \\
      --replace "os.path.abspath(base / user_path)" \\
      -- python3 -B -m unittest test_path_boundary
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv", "venv", "node_modules")


def _run(cmd: list[str], cwd: Path, timeout: float) -> tuple[bool, str]:
    try:
        r = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    return r.returncode == 0, (r.stdout + r.stderr)[-2000:]


def check(project: str | Path, rel_file: str, find: str, replace: str, cmd: list[str],
          timeout: float = 300.0) -> dict:
    root = Path(project).resolve()
    if not cmd:
        raise ValueError("test command is required")
    if find == replace:
        raise ValueError("--find and --replace are identical")
    given = root / rel_file
    # Check the link itself before resolving: resolve() follows it, so is_symlink()
    # on the resolved path is always False.
    if given.is_symlink():
        raise ValueError("--file must not be a symlink")
    target = given.resolve()
    if root not in target.parents or not target.is_file():
        raise ValueError("--file must be a regular file inside the project")
    text = target.read_text(encoding="utf-8")
    hits = text.count(find)
    if hits != 1:
        raise ValueError(f"--find must occur exactly once in {rel_file} (found {hits})")

    with tempfile.TemporaryDirectory(prefix="mutation-") as tmp:
        base_dir = Path(tmp) / "base"
        mut_dir = Path(tmp) / "mutant"
        # symlinks=True copies links as links, so nothing outside the project is pulled in.
        shutil.copytree(root, base_dir, symlinks=True, ignore=IGNORE)
        shutil.copytree(root, mut_dir, symlinks=True, ignore=IGNORE)
        (mut_dir / rel_file).write_text(text.replace(find, replace, 1), encoding="utf-8")
        base_ok, base_log = _run(cmd, base_dir, timeout)
        mut_ok, mut_log = _run(cmd, mut_dir, timeout)

    if not base_ok:
        verdict = "baseline-failing"
    elif mut_ok:
        verdict = "vacuous"
    else:
        verdict = "detected"
    return {"verdict": verdict, "file": rel_file, "baseline_passed": base_ok,
            "mutant_passed": mut_ok, "baseline_tail": base_log[-500:], "mutant_tail": mut_log[-500:]}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("project")
    p.add_argument("--file", required=True)
    p.add_argument("--find", required=True)
    p.add_argument("--replace", required=True)
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--json", action="store_true", dest="as_json")
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        p.error("put the test command after --")
    split = argv.index("--")
    a = p.parse_args(argv[:split])
    cmd = argv[split + 1:]
    try:
        res = check(a.project, a.file, a.find, a.replace, cmd, a.timeout)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"{res['verdict']}: baseline_passed={res['baseline_passed']} mutant_passed={res['mutant_passed']}")
    return 0 if res["verdict"] == "detected" else 1


if __name__ == "__main__":
    sys.exit(main())
