"""Structural test: the PDF dependency must be declared in both install
surfaces so Docker (requirements.txt) and dev installs (pyproject extras) stay
in sync. Triangulation skipped — purely structural dependency declaration with a
single deterministic output.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_requirements_txt_declares_fpdf2():
    content = (ROOT / "api" / "requirements.txt").read_text()
    assert "fpdf2" in content


def test_pyproject_api_extras_declare_fpdf2():
    content = (ROOT / "pyproject.toml").read_text()
    assert "fpdf2" in content