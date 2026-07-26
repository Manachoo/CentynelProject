"""Unit tests for ``ia_forense.agents.diagnostics``.

Covers the zero-behavior-change observability layer added in SDD change
``llm-finding-gap``:

- ``DiagnosticsCollector`` raw-response capture (both callback hooks,
  content + tool-calls paths, multi-invocation behavior).
- ``drop_probe`` per-validator mapping for ``_reject_placeholders``,
  ``_enforce_data_flow_trace``, ``_normalize_category`` (default), plus the
  raw-Literal fallback and the bloat cap.
- ``build_input_state`` snapshot construction (incl. the empty-context
  path — REQ-3 explicitly records ``0`` rather than omitting).
- ``_file_inventory_drops`` REQ-7 attribution — records the would-be drop
  WITHOUT altering finding production (the real ``_validate_findings`` runs
  downstream).
- ``build_specialist_diagnostic`` / ``build_error_diagnostic`` record
  builders for the success and crash paths.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from ia_forense.agents.diagnostics import (
    DiagnosticsCollector,
    MAX_DROPS,
    RAW_PREVIEW_CAP,
    build_error_diagnostic,
    build_input_state,
    build_specialist_diagnostic,
    drop_probe,
)
from ia_forense.models.schema import AuditFinding


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _make_response(
    *,
    content: object | None = None,
    tool_calls: list | None = None,
    text: str = "",
) -> SimpleNamespace:
    """Build a minimal fake LLMResponse compatible with the collector."""
    message = SimpleNamespace(
        content=content,
        tool_calls=tool_calls,
        additional_kwargs={},
    )
    gen = SimpleNamespace(text=text, message=message)
    return SimpleNamespace(generations=[[gen]])


def _valid_finding(**overrides) -> dict:
    """Return a dict that passes ``AuditFinding.model_validate`` cleanly.

    Defaults to a non-exempt category (Injection) WITH ``data_flow_trace``
    so the model_validator does not raise. Static-data categories use a
    separate fixture below.
    """
    base = {
        "file_path": "src/app.py",
        "start_line": 1,
        "end_line": 5,
        "category": "Injection",
        "severity": "Critical",
        "blast_radius": "Systemic",
        "issue_title": "SQL Injection in user_id param",
        "data_flow_trace": "1. user input -> 2. raw SQL string -> 3. execute()",
        "proof_of_concept": "Craft a malicious user_id to read all rows.",
        "evidence": "Raw string interpolation in execute() call.",
        "suggested_fix": "Use parameterized queries with %s placeholders.",
    }
    base.update(overrides)
    return base


def _static_finding(**overrides) -> dict:
    """A finding in an exempt category (no data_flow_trace needed)."""
    return _valid_finding(
        category="Data Leak",
        data_flow_trace=None,
        issue_title="Stack trace leaked to user",
        proof_of_concept="Trigger an exception and observe the response body.",
        evidence="Verbose error handler echoes the exception details.",
        suggested_fix="Return a generic 500 response without internals.",
        **overrides,
    )


# ---------------------------------------------------------------------------
# DiagnosticsCollector — raw capture
# ---------------------------------------------------------------------------


class TestDiagnosticsCollectorCapture:
    """Raw response capture via both ``on_llm_end`` and ``on_chat_model_end``."""

    def test_on_llm_end_captures_plain_content(self):
        collector = DiagnosticsCollector()
        collector.on_llm_end(_make_response(content="raw LLM output"))

        assert collector.raw_response == "raw LLM output"
        assert collector.raw_response_length == len("raw LLM output")
        assert collector.invocations == 1
        assert collector.raw_findings == []

    def test_on_chat_model_end_captures_same_as_on_llm_end(self):
        """Per design, both hooks must capture so the collector works across providers."""
        collector = DiagnosticsCollector()
        collector.on_chat_model_end(_make_response(content="chat model text"))

        assert collector.raw_response == "chat model text"
        assert collector.invocations == 1

    def test_captures_findings_from_json_content(self):
        """JSON-mode structured output puts findings inside a JSON string."""
        collector = DiagnosticsCollector()
        payload = '{"findings": [{"issue_title": "a"}, {"issue_title": "b"}]}'
        collector.on_llm_end(_make_response(content=payload))

        assert collector.raw_findings == [{"issue_title": "a"}, {"issue_title": "b"}]
        assert collector.raw_response == payload

    def test_captures_findings_from_tool_call_args(self):
        """Tool-calling structured output stores args on ``tool_calls[].args``."""
        args = {"findings": [{"issue_title": "x"}, {"issue_title": "y"}]}
        tool_calls = [SimpleNamespace(args=args)]
        collector = DiagnosticsCollector()
        collector.on_llm_end(_make_response(content=None, tool_calls=tool_calls))

        assert collector.raw_findings == [{"issue_title": "x"}, {"issue_title": "y"}]

    def test_multiple_invocations_overwrite_with_most_recent(self):
        """Most-recent emission wins (drop-probe reads the latest, not all)."""
        collector = DiagnosticsCollector()
        collector.on_llm_end(_make_response(content="first"))
        collector.on_llm_end(_make_response(content="second"))

        assert collector.raw_response == "second"
        assert collector.invocations == 2

    def test_empty_generations_does_not_capture(self):
        """Malformed response (empty generations) is silently ignored."""
        collector = DiagnosticsCollector()
        collector.on_llm_end(SimpleNamespace(generations=[]))

        assert collector.raw_response == ""
        assert collector.invocations == 0
        assert collector.raw_findings == []

    def test_empty_response_records_parse_error_marker(self):
        """When invocations fired but produced no text, helpers flag ``empty_response``."""
        collector = DiagnosticsCollector()
        collector.on_llm_end(_make_response(content=""))

        assert collector.invocations == 1
        # The marker is computed at record-build time, but the raw fields stay empty.
        assert collector.raw_response == ""
        assert collector.raw_response_length == 0


# ---------------------------------------------------------------------------
# drop_probe — per-validator mapping
# ---------------------------------------------------------------------------


class TestDropProbeValidatorMapping:
    """Each drop_validator name must surface for a crafted invalid finding."""

    def test_valid_findings_produce_no_drops(self):
        result = drop_probe([_valid_finding(), _static_finding()])
        assert result == {"drops": [], "overflow": 0}

    def test_reject_placeholders_drop(self):
        """An ``evidence`` value in the blocklist triggers ``_reject_placeholders``."""
        raw = _valid_finding(evidence="placeholder")
        result = drop_probe([raw])

        assert result["overflow"] == 0
        assert len(result["drops"]) == 1
        drop = result["drops"][0]
        assert drop["finding_index"] == 0
        assert drop["validator"] == "_reject_placeholders"
        assert drop["field"] == "evidence"
        assert "placeholder" in drop["value_preview"]

    def test_empty_string_field_rejected_as_placeholders_variant(self):
        """Empty string triggers the same validator with a different error message."""
        raw = _valid_finding(evidence="   ")  # blank, after strip → non-empty predicate fails
        result = drop_probe([raw])

        # Empty string fails the `not v.strip()` branch BEFORE the blocklist check,
        # raising "Field must be a non-empty string" (the "non-empty string" branch
        # in _translate_drop).
        assert len(result["drops"]) == 1
        assert result["drops"][0]["validator"] == "_reject_placeholders"

    def test_enforce_data_flow_trace_drop(self):
        """Injection finding without ``data_flow_trace`` triggers the model_validator."""
        raw = _valid_finding(data_flow_trace=None)
        result = drop_probe([raw])

        assert len(result["drops"]) == 1
        drop = result["drops"][0]
        # The model_validator emits a model-wide error (loc is empty), so the
        # drop validator is mapped from the message text — the contract we
        # assert on. (Field/value_preview content depends on Pydantic's loc policy
        # and is implementation-detail.)
        assert drop["validator"] == "_enforce_data_flow_trace"
        assert drop["finding_index"] == 0

    def test_normalize_category_drop_for_unknown_unmapped_category(self):
        """A raw value the alias map cannot normalize triggers the Literal validator.

        ``_normalize_category`` returns the stripped original when no alias
        matches → Pydantic's Literal fails → surfacing as a ``category``-field
        drop (mapped to ``_normalize_category`` per design's per-validator contract).
        """
        raw = _valid_finding(category="DefinitelyNotACategory")
        result = drop_probe([raw])

        category_drops = [d for d in result["drops"] if d["field"] == "category"]
        assert len(category_drops) == 1
        assert category_drops[0]["validator"] == "_normalize_category"

    def test_bloat_cap_at_max_drops_with_overflow_counter(self):
        """More than MAX_DROPS findings cap the kept list and report the surplus."""
        raws = [_valid_finding(evidence="placeholder") for _ in range(MAX_DROPS + 10)]
        result = drop_probe(raws)

        assert len(result["drops"]) == MAX_DROPS
        assert result["overflow"] == 10

    def test_non_dict_item_recorded_as_invalid_type(self):
        """A non-dict entry in the raw list is recorded for diagnostics without crashing."""
        result = drop_probe([_valid_finding(), "not-a-dict", 42])

        # The two non-dict entries produce one drop each.
        invalid_drops = [d for d in result["drops"] if d["validator"] == "invalid_type"]
        assert len(invalid_drops) == 2
        assert all(d["finding_index"] in (1, 2) for d in invalid_drops)

    def test_each_drop_carries_preview_payload_for_debugging(self):
        """Drops include ``value_preview`` and ``finding_preview`` for human inspection."""
        raw = _valid_finding(evidence="string")  # blocklist entry
        result = drop_probe([raw])
        drop = result["drops"][0]

        assert drop["value_preview"]
        assert drop["finding_preview"]
        # Previews are capped by their respective caps from diagnostics.py.
        assert len(drop["value_preview"]) <= 200  # findable even after UTF-8 truncation
        assert len(drop["finding_preview"]) <= 200


# ---------------------------------------------------------------------------
# build_input_state
# ---------------------------------------------------------------------------


class TestBuildInputState:
    """Input-state snapshot — REQ-3 records counts explicitly, never omits."""

    def test_normal_state_produces_all_counters(self):
        state = {
            "code_context": "x" * 1500,
            "heatmap": {"sast_findings": [{"a": 1}, {"b": 2}, {"c": 3}]},
            "valid_files": ["a.py", "b.py"],
        }
        result = build_input_state(state)

        assert result == {
            "code_context_chars": 1500,
            "code_context_empty": False,
            "heatmap_findings": 3,
            "valid_files": 2,
        }

    def test_empty_code_context_records_zero_not_omitted(self):
        """REQ-3 scenario: empty code_context must surface as ``0`` (explicit)."""
        state = {"code_context": "", "heatmap": {"sast_findings": []}, "valid_files": []}
        result = build_input_state(state)

        assert result["code_context_chars"] == 0
        assert result["code_context_empty"] is True
        assert result["heatmap_findings"] == 0
        assert result["valid_files"] == 0

    def test_missing_keys_default_safely(self):
        """A sparse state with no keys at all yields all-zero counters."""
        result = build_input_state({})

        assert result == {
            "code_context_chars": 0,
            "code_context_empty": True,
            "heatmap_findings": 0,
            "valid_files": 0,
        }

    def test_none_values_are_treated_as_empty(self):
        """A heatmap of ``None`` (degraded mode) must not blow up counting."""
        result = build_input_state({"code_context": None, "heatmap": None, "valid_files": None})

        assert result["code_context_chars"] == 0
        assert result["code_context_empty"] is True
        assert result["heatmap_findings"] == 0
        assert result["valid_files"] == 0


# ---------------------------------------------------------------------------
# _file_inventory_drops — REQ-7 attribution (no actual drop)
# ---------------------------------------------------------------------------


class TestFileInventoryDrops:
    """The file-inventory pre-check records attribution WITHOUT filtering.

    Finding production stays the responsibility of ``_validate_findings``
    (which the orchestrator runs as the real filter). The probe is purely
    observational — design decision #8.
    """

    def test_path_mismatch_attributes_drop_to_emitting_agent(self):
        from ia_forense.agents.diagnostics import _file_inventory_drops

        findings = [
            AuditFinding(
                **_valid_finding(
                    file_path="repo/src/missing.py",
                    issue_title="Path mismatch in produced finding",
                ),
            ),
        ]
        result = _file_inventory_drops(findings, valid_files=["src/app.py"], agent="hunter")

        assert len(result["drops"]) == 1
        drop = result["drops"][0]
        assert drop["validator"] == "_validate_findings"
        assert drop["field"] == "file_path"
        assert drop["agent_source"] == "hunter"                # REQ-7 attribution
        assert drop["file_path"] == "repo/src/missing.py"      # REQ-7 path field
        assert drop["issue_title"] == "Path mismatch in produced finding"  # REQ-7 title

    def test_matching_path_produces_no_drops(self):
        from ia_forense.agents.diagnostics import _file_inventory_drops

        findings = [AuditFinding(**_valid_finding(file_path="src/app.py"))]
        result = _file_inventory_drops(findings, valid_files=["src/app.py"], agent="guardian")

        assert result == {"drops": [], "overflow": 0}

    def test_empty_valid_files_returns_empty_drops(self):
        """``_validate_findings`` passes through when valid_files is empty (legacy)."""
        from ia_forense.agents.diagnostics import _file_inventory_drops

        findings = [AuditFinding(**_valid_finding())]
        result = _file_inventory_drops(findings, valid_files=[], agent="hunter")

        assert result == {"drops": [], "overflow": 0}


# ---------------------------------------------------------------------------
# Record builders
# ---------------------------------------------------------------------------


class TestBuildSpecialistDiagnostic:
    """Success-path record builder."""

    def test_records_emitted_validated_and_caps_metadata(self):
        collector = DiagnosticsCollector()
        collector.raw_response = "x" * (RAW_PREVIEW_CAP + 50)  # over cap → truncated preview
        collector.raw_response_length = RAW_PREVIEW_CAP + 50
        collector.raw_findings = [_valid_finding(), _static_finding()]

        findings = [AuditFinding(**_valid_finding())]  # only the valid one survived _validate_findings
        llm = SimpleNamespace(model_name="claude-sonnet-4-20250514")
        record = build_specialist_diagnostic(
            agent="guardian",
            llm=llm,
            collector=collector,
            findings=findings,
            valid_files=["src/app.py"],
            input_state=build_input_state({"code_context": "x"}),
        )

        assert record["agent"] == "guardian"
        assert record["model"] == "claude-sonnet-4-20250514"
        assert record["findings_emitted"] == 2          # raw count
        assert record["findings_validated"] == 1         # post-filter count
        assert record["error"] is None
        # ``_truncate`` keeps the cap chars and appends one ellipsis char (cap+1 max).
        assert len(record["raw_response_preview"]) <= RAW_PREVIEW_CAP + 1
        assert record["validation_drops"] == []          # both raw entries are valid
        assert record["validation_drops_overflow"] == 0
        assert "input_state" in record and record["input_state"]["code_context_chars"] == 1

    def test_sast_verdicts_threaded_through_when_present(self):
        collector = DiagnosticsCollector()
        collector.raw_findings = []
        verdicts = [{"finding_index": 0, "verdict": "CONFIRMED", "reasoning": "explicable"}]
        record = build_specialist_diagnostic(
            agent="sast_summarizer",
            llm=SimpleNamespace(model_name="m1"),
            collector=collector,
            findings=[],
            valid_files=[],
            input_state={},
            sast_verdicts=verdicts,
        )

        assert record["sast_verdicts"] == verdicts
        assert record["findings_emitted"] == 0


class TestBuildErrorDiagnostic:
    """Crash-path record — observability on agent failure (design decision #6)."""

    def test_error_path_captures_exception_message_and_zero_validated(self):
        collector = DiagnosticsCollector()
        collector.raw_findings = [_valid_finding(), _static_finding()]
        record = build_error_diagnostic(
            agent="hunter",
            llm=SimpleNamespace(model_name="m"),
            collector=collector,
            input_state={},
            exc=RuntimeError("LLM API error"),
        )

        assert record["agent"] == "hunter"
        assert record["error"] == "LLM API error"
        assert record["findings_validated"] == 0
        assert record["findings_emitted"] == 2              # what the raw call had emitted
        assert record["validation_drops"] == []
        assert record["validation_drops_overflow"] == 0

    def test_error_message_truncated_to_200_chars(self):
        collector = DiagnosticsCollector()
        record = build_error_diagnostic(
            agent="inquisitor",
            llm=None,
            collector=collector,
            input_state={},
            exc=ValueError("X" * 500),
        )

        assert len(record["error"]) <= 200