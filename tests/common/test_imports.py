"""Every module of the package can be the first one a program imports."""

from __future__ import annotations

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from tests.conftest import ROOT

PACKAGE = ROOT / "src" / "iltero_schemas"
# The program that imports each module with every module of the package forgotten first, as a fresh interpreter would
# find it, and prints each module that failed with the reason.
_IMPORT_EACH_FIRST = """
import importlib
import sys

names = sys.argv[1:]
failed = []
for name in names:
    for loaded in [m for m in sys.modules if m == "iltero_schemas" or m.startswith("iltero_schemas.")]:
        del sys.modules[loaded]
    try:
        importlib.import_module(name)
    except Exception as error:
        failed.append(f"{name}: {type(error).__name__}: {error}")
print("\\n".join(failed))
"""


def _module_names() -> list[str]:
    names = []
    for path in sorted(PACKAGE.rglob("*.py")):
        parts = path.relative_to(PACKAGE.parent).with_suffix("").parts
        names.append(".".join(parts[:-1] if parts[-1] == "__init__" else parts))
    return names


def _failures_of(names: list[str]) -> str:
    done = subprocess.run(
        [sys.executable, "-I", "-c", _IMPORT_EACH_FIRST, *names],
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return done.stdout.strip()


def test_each_module_imports_first_in_a_fresh_interpreter() -> None:
    # Every module, those of the vectors too. It is the slowest test of the package (each module needs its own fresh
    # load of everything it imports), so the modules are shared out over as many interpreters as there are cores.
    names = _module_names()
    # One interpreter per share of the modules, running side by side to keep the test fast.
    workers = min(os.cpu_count() or 1, 8)
    shares = [names[start::workers] for start in range(workers)]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        failures = [text for text in pool.map(_failures_of, shares) if text]
    assert not failures, "these modules fail when imported first:\n" + "\n".join(failures)
