import shutil
import textwrap

import pytest


@pytest.fixture
def tree(tmp_path):
    """tree({"app.py": "..."}, "repo") writes files and returns the folder."""
    def make(files, name="repo"):
        root = tmp_path / name
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(textwrap.dedent(text))
        root.mkdir(exist_ok=True)
        return root
    return make


def pytest_collection_modifyitems(items):
    missing = [t for t in ("semgrep", "checkov", "detect-secrets") if not shutil.which(t)]
    for item in items:
        if "tools" in item.keywords and missing:
            item.add_marker(pytest.mark.skip(reason=f"missing {missing}"))
