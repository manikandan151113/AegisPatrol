import importlib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DB_DIR = PROJECT_ROOT / "backend" / "database"


def test_database_package_has_dunder_init():
    assert (DB_DIR / "__init__.py").is_file()
    assert not (DB_DIR / "_init_.py").exists()


def test_database_submodules_importable():
    pkg = importlib.import_module("backend.database")
    assert pkg.__file__ is not None
    assert Path(pkg.__file__).resolve() == (DB_DIR / "__init__.py").resolve()

    for submodule in ("connection", "models", "repositories"):
        mod = importlib.import_module(f"backend.database.{submodule}")
        assert mod is not None
