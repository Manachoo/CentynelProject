"""Tests for ia_forense.graphify.runner — code-only graphify with .graphifyignore management.

Strict TDD: these tests were written BEFORE the runner refactor. They describe the
expected behavior from the SDD spec (graphify-code-only):
  1. Creates and cleans up a temporary .graphifyignore when none exists.
  2. Backs up and restores an existing .graphifyignore.
  3. Cleans up in a `finally` block even when graphify raises.
  4. Builds the extract command WITH --backend selected from LLM env vars
     (YAML configs and text docs need the LLM backend for semantic extraction).
"""

import subprocess
from pathlib import Path
from typing import List
from unittest.mock import MagicMock

import pytest

from ia_forense.graphify import runner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_version_ok() -> MagicMock:
    """A subprocess.run result that simulates `graphify --version` succeeding."""
    r = MagicMock()
    r.returncode = 0
    r.stdout = "graphify 1.0.0"
    r.stderr = ""
    return r


def _make_extract_ok() -> MagicMock:
    """A subprocess.run result that simulates `graphify extract` succeeding."""
    r = MagicMock()
    r.returncode = 0
    r.stdout = ""
    r.stderr = ""
    return r


def _setup_extract_capture(monkeypatch, captured_cmds: List[list]):
    """Patch subprocess.run so the version check passes and the extract call
    succeeds while recording every invocation's argv into `captured_cmds`."""

    def fake_run(cmd, *args, **kwargs):
        captured_cmds.append(list(cmd))
        if cmd[:2] == ["graphify", "--version"]:
            return _make_version_ok()
        if cmd[:2] == ["graphify", "extract"]:
            return _make_extract_ok()
        r = MagicMock()
        r.returncode = 0
        return r

    monkeypatch.setattr(runner.subprocess, "run", fake_run)


def _setup_extract_raises(monkeypatch, captured_cmds: List[list]):
    """Like _setup_extract_capture, but the extract call raises CalledProcessError."""

    def fake_run(cmd, *args, **kwargs):
        captured_cmds.append(list(cmd))
        if cmd[:2] == ["graphify", "extract"]:
            raise subprocess.CalledProcessError(
                returncode=2, cmd=cmd, output="boom out", stderr="boom err"
            )
        return _make_version_ok()

    monkeypatch.setattr(runner.subprocess, "run", fake_run)


def _seed_report(repo_path: Path, body: str = "# report"):
    """Create the GRAPH_REPORT.md that run_graphify reads at the end."""
    out_dir = repo_path / "graphify-out"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "GRAPH_REPORT.md").write_text(body, encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Creates and cleans up .graphifyignore when none exists
# ---------------------------------------------------------------------------

def test_creates_and_cleans_up_graphifyignore(tmp_path, monkeypatch):
    captured_cmds: List[list] = []
    seen_during_run: List[bool] = []
    seen_content: List[str] = []

    def fake_run(cmd, *args, **kwargs):
        captured_cmds.append(list(cmd))
        if cmd[:2] == ["graphify", "--version"]:
            return _make_version_ok()
        if cmd[:2] == ["graphify", "extract"]:
            ig = tmp_path / ".graphifyignore"
            seen_during_run.append(ig.exists())
            if ig.exists():
                seen_content.append(ig.read_text(encoding="utf-8"))
            return _make_extract_ok()
        r = MagicMock()
        r.returncode = 0
        return r

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    _seed_report(tmp_path)

    runner.run_graphify(str(tmp_path))

    # .graphifyignore must NOT remain after the run
    assert not (tmp_path / ".graphifyignore").exists()
    # It DID exist while graphify extract was running
    assert seen_during_run == [True]
    # The ignore file contained every hard-coded pattern
    assert seen_content, "extract call did not observe .graphifyignore"
    content = seen_content[0]
    for pattern in runner.IGNORE_PATTERNS:
        assert pattern in content, f"missing pattern {pattern!r} in ignore file"


# ---------------------------------------------------------------------------
# 2. Backs up and restores an existing .graphifyignore
# ---------------------------------------------------------------------------

def test_backs_up_and_restores_existing_graphifyignore(tmp_path, monkeypatch):
    original_content = "vendor/\n*.lock\n# my custom rule\n"
    (tmp_path / ".graphifyignore").write_text(original_content, encoding="utf-8")
    _seed_report(tmp_path)

    seen_content: List[str] = []

    def fake_run(cmd, *args, **kwargs):
        if cmd[:2] == ["graphify", "--version"]:
            return _make_version_ok()
        if cmd[:2] == ["graphify", "extract"]:
            ig = tmp_path / ".graphifyignore"
            seen_content.append(ig.read_text(encoding="utf-8"))
            return _make_extract_ok()
        r = MagicMock()
        r.returncode = 0
        return r

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    runner.run_graphify(str(tmp_path))

    ig = tmp_path / ".graphifyignore"
    bak = tmp_path / ".graphifyignore.bak"
    # DURING the extract call the ignore file held the custom rules + added patterns
    assert seen_content, "extract call did not observe .graphifyignore"
    during = seen_content[0]
    assert "vendor/" in during, "original rules were lost during run"
    for pattern in runner.IGNORE_PATTERNS:
        assert pattern in during, f"pattern {pattern!r} not appended during run"
    # After the run: original content is restored EXACTLY
    assert ig.exists()
    assert ig.read_text(encoding="utf-8") == original_content
    # Backup file must be removed
    assert not bak.exists()


# ---------------------------------------------------------------------------
# 3. Cleans up in `finally` when graphify raises CalledProcessError
# ---------------------------------------------------------------------------

def test_cleans_up_on_failure(tmp_path, monkeypatch):
    # No pre-existing ignore file → created_new path
    _seed_report(tmp_path)
    existed_during: List[bool] = []

    def fake_run(cmd, *args, **kwargs):
        if cmd[:2] == ["graphify", "--version"]:
            return _make_version_ok()
        if cmd[:2] == ["graphify", "extract"]:
            existed_during.append((tmp_path / ".graphifyignore").exists())
            raise subprocess.CalledProcessError(
                returncode=2, cmd=cmd, output="boom out", stderr="boom err"
            )
        r = MagicMock()
        r.returncode = 0
        return r

    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError):
        runner.run_graphify(str(tmp_path))

    # The temp .graphifyignore WAS created before the extract call
    assert existed_during == [True], "ignore file was not created before extract"
    # And it is gone after the failure (finally cleanup)
    assert not (tmp_path / ".graphifyignore").exists()


def test_restores_backup_on_failure(tmp_path, monkeypatch):
    """Triangulation: when an existing .graphifyignore exists and graphify
    fails, the ORIGINAL content is restored (not the appended patterns)."""
    original_content = "keep-me/\n"
    (tmp_path / ".graphifyignore").write_text(original_content, encoding="utf-8")
    _seed_report(tmp_path)
    seen_content: List[str] = []

    def fake_run(cmd, *args, **kwargs):
        if cmd[:2] == ["graphify", "--version"]:
            return _make_version_ok()
        if cmd[:2] == ["graphify", "extract"]:
            ig = tmp_path / ".graphifyignore"
            seen_content.append(ig.read_text(encoding="utf-8"))
            raise subprocess.CalledProcessError(
                returncode=2, cmd=cmd, output="boom out", stderr="boom err"
            )
        r = MagicMock()
        r.returncode = 0
        return r

    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError):
        runner.run_graphify(str(tmp_path))

    # During the (failed) extract call, patterns HAD been appended
    assert seen_content, "extract call did not observe .graphifyignore"
    during = seen_content[0]
    assert "keep-me/" in during
    assert runner.IGNORE_PATTERNS[0] in during, "patterns were not appended before failure"

    ig = tmp_path / ".graphifyignore"
    bak = tmp_path / ".graphifyignore.bak"
    # After failure: ORIGINAL content restored, backup removed
    assert ig.exists()
    assert ig.read_text(encoding="utf-8") == original_content
    assert not bak.exists()


# ---------------------------------------------------------------------------
# 4. Command is built WITH --backend selected from LLM env vars
#    (YAML configs and text docs need the LLM backend for semantic extraction)
# ---------------------------------------------------------------------------

def test_backend_flag_in_command_with_yaml(tmp_path, monkeypatch):
    """When LLM provider env vars are set, run_graphify must append the matching
    ``--backend`` flag so graphify routes text docs (e.g. YAML configs) to the
    LLM instead of auto-detecting and potentially hanging on large doc sets."""
    captured_cmds: List[list] = []
    _seed_report(tmp_path)
    _setup_extract_capture(monkeypatch, captured_cmds)

    # Gemini takes precedence over Anthropic, but OpenAI base URL wins first.
    monkeypatch.setenv("OPENAI_BASE_URL", "https://openrouter.example.com/api")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("GOOGLE_API_KEY", "fake-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key")

    runner.run_graphify(str(tmp_path))

    extract_cmds = [c for c in captured_cmds if c[:2] == ["graphify", "extract"]]
    assert extract_cmds, "no extract command was issued"
    for cmd in extract_cmds:
        assert "--backend" in cmd, f"--backend must appear: {cmd}"
        # OpenAI base URL takes priority in the runner's backend selection.
        assert cmd == [
            "graphify", "extract", str(tmp_path),
            "--backend", "openai",
        ], f"unexpected cmd: {cmd}"


def test_backend_gemini_when_no_openai_base(tmp_path, monkeypatch):
    """Without OPENAI_BASE_URL, the Gemini credentials select the gemini backend."""
    captured_cmds: List[list] = []
    _seed_report(tmp_path)
    _setup_extract_capture(monkeypatch, captured_cmds)

    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    runner.run_graphify(str(tmp_path))

    extract_cmds = [c for c in captured_cmds if c[:2] == ["graphify", "extract"]]
    assert extract_cmds, "no extract command was issued"
    for cmd in extract_cmds:
        assert cmd == [
            "graphify", "extract", str(tmp_path),
            "--backend", "gemini",
        ], f"unexpected cmd: {cmd}"


def test_no_backend_flag_when_no_credentials(tmp_path, monkeypatch):
    """When no LLM credentials are present, no --backend flag is appended so
    graphify runs locally with tree-sitter (no API key required)."""
    captured_cmds: List[list] = []
    _seed_report(tmp_path)
    _setup_extract_capture(monkeypatch, captured_cmds)

    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    runner.run_graphify(str(tmp_path))

    extract_cmds = [c for c in captured_cmds if c[:2] == ["graphify", "extract"]]
    assert extract_cmds, "no extract command was issued"
    for cmd in extract_cmds:
        assert "--backend" not in cmd, f"--backend must not appear: {cmd}"
        assert cmd == ["graphify", "extract", str(tmp_path)], f"unexpected cmd: {cmd}"