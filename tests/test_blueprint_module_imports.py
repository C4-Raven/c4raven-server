"""Guard against importing a blueprint module by its package-level name.

The blueprint packages re-export each Blueprint object under the same name as
its module (``raven.blueprints.marti_api.data_package_marti_api`` is both a
module and, on the package, a Blueprint). ``from raven.blueprints.marti_api
import data_package_marti_api`` therefore yields the Blueprint, and any helper
looked up on it fails with AttributeError at request time: this broke
"send file to user" and the Network tab's partner names. Import such modules
with importlib.import_module instead.
"""
import ast
import importlib
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1] / "raven"


def _offending_imports():
    hits = []
    for path in ROOT.rglob("*.py"):
        if path.name == "__init__.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.module:
                continue
            if not node.module.startswith("raven.blueprints"):
                continue
            for alias in node.names:
                try:
                    pkg = importlib.import_module(node.module)
                    sub = importlib.import_module(f"{node.module}.{alias.name}")
                except ImportError:
                    continue
                if getattr(pkg, alias.name, None) is not sub:
                    hits.append(f"{path.relative_to(ROOT.parent)}:{node.lineno} "
                                f"from {node.module} import {alias.name}")
    return hits


def test_no_blueprint_shadowed_module_imports():
    assert _offending_imports() == []


@pytest.mark.parametrize(
    "module, attrs",
    [
        ("raven.blueprints.marti_api.data_package_marti_api",
         ["create_data_package_zip", "save_data_package_file", "DataPackageUploadError"]),
        ("raven.blueprints.raven_api.federation_hub_api", ["_client", "_policy_partners"]),
    ],
)
def test_helpers_reachable_via_importlib(module, attrs):
    mod = importlib.import_module(module)
    for attr in attrs:
        assert hasattr(mod, attr), f"{module}.{attr}"
