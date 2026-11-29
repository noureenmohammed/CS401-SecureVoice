"""Verify BOTH course projects with one command.

Runs, for each project, its test suite (pytest) and its acceptance test, using
that project's own .venv, and prints a combined PASS/FAIL summary.

    python verify_both.py
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECTS = [
    ("Project 1 - SecureVoice (3 layers: Affine + DES + AES, RSA)", "SecureVoice"),
    ("Project 2 - SecureVoiceAES (single algorithm: AES-256-GCM)", "SecureVoiceAES"),
]


def venv_python(proj_dir):
    p = os.path.join(proj_dir, ".venv", "Scripts", "python.exe")      # Windows
    if os.path.exists(p):
        return p
    p = os.path.join(proj_dir, ".venv", "bin", "python")              # Linux/Mac
    return p if os.path.exists(p) else None


def run(py, args, cwd):
    try:
        r = subprocess.run([py] + args, cwd=cwd, capture_output=True, text=True, timeout=600)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as exc:
        return 1, f"could not run: {exc}"


def tail(text, n=1):
    lines = [ln for ln in text.strip().splitlines() if ln.strip()]
    return " | ".join(lines[-n:]) if lines else "(no output)"


def main():
    print("=" * 72)
    print(" VERIFYING BOTH CS401 PROJECTS")
    print("=" * 72)
    all_ok = True
    for title, folder in PROJECTS:
        proj = os.path.join(HERE, folder)
        print(f"\n### {title}")
        if not os.path.isdir(proj):
            print(f"  [SKIP] folder not found: {proj}")
            all_ok = False
            continue
        py = venv_python(proj)
        if not py:
            print(f"  [FAIL] no .venv found in {folder}. Create it first:")
            print(f"         cd {folder}")
            print(r"         py -3.13 -m venv .venv")
            print(r"         .\.venv\Scripts\pip install -r requirements.txt")
            all_ok = False
            continue

        code, out = run(py, ["-m", "pytest", "tests", "-q"], proj)
        ok = code == 0
        all_ok &= ok
        print(f"  pytest tests        : {'PASS' if ok else 'FAIL'}  ({tail(out)})")

        code, out = run(py, ["acceptance_test.py"], proj)
        ok = code == 0
        all_ok &= ok
        line = next((l for l in out.splitlines() if "RESULT:" in l), tail(out))
        print(f"  acceptance_test.py  : {'PASS' if ok else 'FAIL'}  ({line.strip()})")

    print("\n" + "=" * 72)
    print(" OVERALL: " + ("BOTH PROJECTS OK " if all_ok else "SOMETHING FAILED - see above"))
    print("=" * 72)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
