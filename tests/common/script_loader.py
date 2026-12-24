"""Loading a maintenance script as a module, as Python does for a script it runs."""

from __future__ import annotations

import importlib.util
import sys
from types import ModuleType

from tests.conftest import ROOT

SCRIPTS = ROOT / "scripts"


def load_script(script: str) -> ModuleType:
    """The module of ``script`` (a file name in ``scripts/``), loaded under its own name; a script imports its siblings
    and a dataclass finds its module by name, so both are made possible first."""
    if str(SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location(script.removesuffix(".py"), SCRIPTS / script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module
