"""The hosted SDK matrix must cover every advertised Python version."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


def test_ci_matrix_matches_classifiers():
    workflow = ROOT / ".github" / "workflows" / "ci.yml"
    if not workflow.is_file():
        pytest.skip("not running from a repository checkout")

    pyproject = (ROOT / "sdk" / "python" / "pyproject.toml").read_text(encoding="utf-8")
    advertised = re.findall(r'"Programming Language :: Python :: (3\.\d+)"', pyproject)

    text = workflow.read_text(encoding="utf-8")
    matrix = re.search(
        r"^  sdk-python:\n(?:    [^\n]*\n|\n)*?^      matrix:\n"
        r"(?:        #[^\n]*\n)*        python:\n((?:          - [^\n]*\n)+)",
        text, re.M,
    )
    assert matrix, "sdk-python python matrix not found in ci.yml"
    tested = re.findall(r'"(3\.\d+)"', matrix.group(1))

    assert advertised
    assert sorted(tested) == sorted(advertised)
