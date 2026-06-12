"""Tests for Hunter (Cazador) specialist two-step GitNexus flow.

Tests the run_hunter_two_step() factory which implements:
  Step 1: ReAct agent + GitNexus MCP tools -> evidence_summary
  Step 2: Structured-output LLM -> FindingsList
"""

from __future__ import annotations

from unittest.mock import MagicMock, Mock, patch

import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.runnables import Runnable

from ia_forense.models.schema import AuditFinding, FindingsList


def _make_valid_finding(**overrides) -> AuditFinding:
    """Helper to create a valid AuditFinding for testing."""
    defaults = dict(
        file_path="src/userService.ts",
        start_line=45,
        end_line=67,
        category="Injection",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="SQL Injection via mass assignment",
        data_flow_trace="1. req.body.role -> 2. userService.create() -> 3. db.query(INSERT)",
        proof_of_concept="Attacker sends role=admin in registration body to escalate privileges",
        evidence="User-controlled 'role' field passed directly to INSERT query without exclusion",
        suggested_fix="Exclude 'role' from the destructured user input before passing to db.query",
    )
    defaults.update(overrides)
    return AuditFinding(**defaults)


class _MockStructuredLLM(Runnable):
    """A mock that implements Runnable so it works with prompt | structured_llm."""

    def __init__(self, return_value: FindingsList):
        self.return_value = return_value
        self.invoke_calls: list = []

    def invoke(self, input, config=None, **kwargs):  # noqa: A002
        self.invoke_calls.append(input)
        return self.return_value


def _bind_structured_output(llm_mock: Mock, return_value: FindingsList) -> _MockStructuredLLM:
    """Configure llm.with_structured_output to return a Runnable mock."""
    structured = _MockStructuredLLM(return_value)
    llm_mock.with_structured_output.return_value = structured
    return structured


@pytest.fixture
def mock_llm():
    return Mock(spec=BaseChatModel)


@pytest.fixture
def mock_mcp_client():
    client = MagicMock()
    client.list_tools.return_value = [
        {"name": "gitnexus_context", "description": "Get symbol context",
         "inputSchema": {"properties": {"name": {"type": "string"}}, "required": ["name"]}},
        {"name": "gitnexus_impact", "description": "Get impact analysis",
         "inputSchema": {"properties": {"target": {"type": "string"}, "direction": {"type": "string"}}, "required": ["target"]}},
        {"name": "gitnexus_query", "description": "Query execution flows",
         "inputSchema": {"properties": {"query": {"type": "string"}}, "required": ["query"]}},
        {"name": "gitnexus_read_file", "description": "Read file snippet",
         "inputSchema": {"properties": {"path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}}, "required": ["path"]}},
    ]
    return client


@pytest.fixture
def sample_heatmap():
    return {
        "sast_findings": [
            {"file": "src/userService.ts", "line": 45, "rule": "sql-injection", "confidence": "high"}
        ],
        "hotspots": ["src/userService.ts", "src/controllers/authController.ts"],
        "status": "completed",
    }


@pytest.fixture
def sample_threat_model():
    return {
        "attack_surfaces": ["User registration API", "Database layer"],
        "technology_risks": ["Raw SQL queries"],
        "structural_weaknesses": ["No input validation layer"],
        "recommended_focus_areas": ["Data flow from user input to database queries"],
    }


class TestHunterTwoStepFlow:
    """Tests for the Hunter two-step GitNexus flow."""

    @patch("ia_forense.agents.specialists.hunter.create_react_agent")
    @patch("ia_forense.agents.specialists.hunter.get_langchain_tools")
    def test_step1_calls_react_agent_with_tools(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Step 1 creates a ReAct agent with MCP tools."""
        from ia_forense.agents.specialists.hunter import run_hunter_two_step

        mock_get_tools.return_value = [Mock()]
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content="Evidence: SQL injection via mass assignment")]
        }
        mock_create_react.return_value = mock_agent

        expected = FindingsList(findings=[_make_valid_finding()])
        _bind_structured_output(mock_llm, expected)

        findings, degraded = run_hunter_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        mock_get_tools.assert_called_once_with(mock_mcp_client)
        mock_create_react.assert_called_once()
        assert mock_create_react.call_args[0][0] is mock_llm

    @patch("ia_forense.agents.specialists.hunter.create_react_agent")
    @patch("ia_forense.agents.specialists.hunter.get_langchain_tools")
    def test_step2_produces_findings_list(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Step 2 produces FindingsList from evidence."""
        from ia_forense.agents.specialists.hunter import run_hunter_two_step

        mock_get_tools.return_value = [Mock()]
        evidence_text = (
            "gitnexus_query('user registration flow') -> router.post('/register') "
            "-> authController.register -> userService.create -> db.query(INSERT). "
            "gitnexus_read_file shows role field not excluded. blast_radius: Systemic."
        )
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content=evidence_text)]
        }
        mock_create_react.return_value = mock_agent

        expected = FindingsList(findings=[_make_valid_finding()])
        structured_llm = _bind_structured_output(mock_llm, expected)

        findings, degraded = run_hunter_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        mock_llm.with_structured_output.assert_called_with(FindingsList)
        assert len(structured_llm.invoke_calls) == 1
        assert findings == expected.findings
        assert degraded is False

    @patch("ia_forense.agents.specialists.hunter.create_react_agent")
    @patch("ia_forense.agents.specialists.hunter.get_langchain_tools")
    def test_blast_radius_from_impact(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """blast_radius populated from gitnexus_impact in evidence."""
        from ia_forense.agents.specialists.hunter import run_hunter_two_step

        mock_get_tools.return_value = [Mock()]
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content="gitnexus_impact: 8 callers, blast_radius=Systemic")]
        }
        mock_create_react.return_value = mock_agent

        expected = FindingsList(findings=[_make_valid_finding(blast_radius="Systemic")])
        _bind_structured_output(mock_llm, expected)

        findings, _ = run_hunter_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        assert findings[0].blast_radius == "Systemic"

    @patch("ia_forense.agents.specialists.hunter.create_react_agent")
    @patch("ia_forense.agents.specialists.hunter.get_langchain_tools")
    def test_empty_evidence_empty_findings(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Empty evidence -> empty FindingsList."""
        from ia_forense.agents.specialists.hunter import run_hunter_two_step

        mock_get_tools.return_value = [Mock()]
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content="No injection paths found.")]
        }
        mock_create_react.return_value = mock_agent

        _bind_structured_output(mock_llm, FindingsList(findings=[]))

        findings, degraded = run_hunter_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        assert findings == []
        assert degraded is False

    @patch("ia_forense.agents.specialists.hunter.create_react_agent")
    @patch("ia_forense.agents.specialists.hunter.get_langchain_tools")
    def test_no_tool_calls_still_proceeds(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """No tool calls -> still proceeds to step 2."""
        from ia_forense.agents.specialists.hunter import run_hunter_two_step

        mock_get_tools.return_value = [Mock()]
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content="No actionable injection paths in heatmap.")]
        }
        mock_create_react.return_value = mock_agent

        structured_llm = _bind_structured_output(mock_llm, FindingsList(findings=[]))

        findings, _ = run_hunter_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        assert len(structured_llm.invoke_calls) == 1


class TestHunterTwoStepFallback:
    """Tests for Hunter fallback when MCP client raises."""

    @patch("ia_forense.agents.specialists.hunter.get_langchain_tools")
    def test_mcp_raises_fallback_degraded(
        self, mock_get_tools, mock_llm, sample_heatmap, sample_threat_model,
    ):
        """MCP crash -> fallback to code_context, degraded=True."""
        from ia_forense.agents.specialists.hunter import run_hunter_two_step

        mock_get_tools.side_effect = RuntimeError("MCP crashed")
        _bind_structured_output(mock_llm, FindingsList(findings=[_make_valid_finding(blast_radius=None)]))

        findings, degraded = run_hunter_two_step(
            mock_llm, MagicMock(), sample_heatmap, sample_threat_model,
            code_context="raw code context",
        )

        assert degraded is True
        assert findings[0].blast_radius is None

    @patch("ia_forense.agents.specialists.hunter.create_react_agent")
    @patch("ia_forense.agents.specialists.hunter.get_langchain_tools")
    def test_normal_path_not_degraded(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Normal path -> degraded=False."""
        from ia_forense.agents.specialists.hunter import run_hunter_two_step

        mock_get_tools.return_value = [Mock()]
        mock_agent = Mock()
        mock_agent.invoke.return_value = {"messages": [AIMessage(content="ok")]}
        mock_create_react.return_value = mock_agent

        _bind_structured_output(mock_llm, FindingsList(findings=[_make_valid_finding()]))

        findings, degraded = run_hunter_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        assert degraded is False


class TestHunterGatherPrompt:
    """Tests for HUNTER_GATHER_PROMPT content."""

    def test_contains_tool_strategy(self):
        from ia_forense.agents.specialists.hunter import HUNTER_GATHER_PROMPT
        assert "gitnexus_context" in HUNTER_GATHER_PROMPT
        assert "gitnexus_impact" in HUNTER_GATHER_PROMPT
        assert "gitnexus_query" in HUNTER_GATHER_PROMPT
        assert "gitnexus_read_file" in HUNTER_GATHER_PROMPT

    def test_enforces_read_limit(self):
        from ia_forense.agents.specialists.hunter import HUNTER_GATHER_PROMPT
        assert "50" in HUNTER_GATHER_PROMPT

    def test_requires_impact_before_blast_radius(self):
        from ia_forense.agents.specialists.hunter import HUNTER_GATHER_PROMPT
        assert "impact" in HUNTER_GATHER_PROMPT.lower()
        assert "blast_radius" in HUNTER_GATHER_PROMPT

    def test_discards_unverifiable(self):
        from ia_forense.agents.specialists.hunter import HUNTER_GATHER_PROMPT
        assert "discard" in HUNTER_GATHER_PROMPT.lower() or "DISCARD" in HUNTER_GATHER_PROMPT

    def test_no_code_context_placeholder(self):
        from ia_forense.agents.specialists.hunter import HUNTER_GATHER_PROMPT
        assert "{code_context}" not in HUNTER_GATHER_PROMPT

    def test_no_valid_files_placeholder(self):
        from ia_forense.agents.specialists.hunter import HUNTER_GATHER_PROMPT
        assert "{valid_files}" not in HUNTER_GATHER_PROMPT


class TestHunterFinalizePrompt:
    """Tests for HUNTER_FINALIZE_PROMPT content."""

    def test_uses_evidence_summary(self):
        from ia_forense.agents.specialists.hunter import HUNTER_FINALIZE_PROMPT
        assert "{evidence_summary}" in HUNTER_FINALIZE_PROMPT

    def test_tool_agnostic(self):
        from ia_forense.agents.specialists.hunter import HUNTER_FINALIZE_PROMPT
        assert "gitnexus" not in HUNTER_FINALIZE_PROMPT.lower()
        assert "mcp" not in HUNTER_FINALIZE_PROMPT.lower()

    def test_references_findings(self):
        from ia_forense.agents.specialists.hunter import HUNTER_FINALIZE_PROMPT
        assert "finding" in HUNTER_FINALIZE_PROMPT.lower()
