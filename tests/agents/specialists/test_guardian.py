"""Tests for Guardian specialist two-step GitNexus flow.

Tests the run_guardian_two_step() factory which implements:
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
        file_path="src/server.ts",
        start_line=340,
        end_line=355,
        category="Broken Access Control",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="Unprotected PUT endpoint",
        data_flow_trace="1. PUT /api/Products/:id -> 2. changeProductChallenge() -> 3. db.update()",
        proof_of_concept="Attacker sends PUT request without auth token to modify product",
        evidence="Endpoint lacks authentication middleware, allowing unauthenticated writes",
        suggested_fix="Add requireAuth middleware before the route handler",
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


@pytest.fixture
def mock_llm():
    """Create a mock LLM whose with_structured_output returns a proper Runnable."""
    llm = Mock(spec=BaseChatModel)
    return llm


def _bind_structured_output(llm_mock: Mock, return_value: FindingsList) -> _MockStructuredLLM:
    """Configure llm.with_structured_output to return a Runnable mock."""
    structured = _MockStructuredLLM(return_value)
    llm_mock.with_structured_output.return_value = structured
    return structured


@pytest.fixture
def mock_mcp_client():
    """Create a mock GitNexusMCPClient."""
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
    """Sample SAST heatmap for testing."""
    return {
        "sast_findings": [
            {"file": "src/server.ts", "line": 340, "rule": "missing-auth", "confidence": "high"}
        ],
        "hotspots": ["src/server.ts", "src/controllers/"],
        "status": "completed",
    }


@pytest.fixture
def sample_threat_model():
    """Sample threat model for testing."""
    return {
        "attack_surfaces": ["API endpoints", "Authentication"],
        "technology_risks": ["Express.js without helmet"],
        "structural_weaknesses": ["Missing middleware layer"],
        "recommended_focus_areas": ["Authorization checks on write endpoints"],
    }


class TestGuardianTwoStepFlow:
    """Tests for the Guardian two-step GitNexus flow."""

    @patch("ia_forense.agents.specialists.guardian.create_react_agent")
    @patch("ia_forense.agents.specialists.guardian.get_langchain_tools")
    def test_step1_calls_react_agent_with_tools(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Step 1 creates a ReAct agent with MCP tools and gathers evidence."""
        from ia_forense.agents.specialists.guardian import run_guardian_two_step

        mock_tools = [Mock(), Mock()]
        mock_get_tools.return_value = mock_tools

        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [
                HumanMessage(content="Analyze heatmap"),
                AIMessage(content="Evidence: PUT /api/Products/:id has no auth middleware."),
            ]
        }
        mock_create_react.return_value = mock_agent

        expected_findings = FindingsList(findings=[_make_valid_finding()])
        _bind_structured_output(mock_llm, expected_findings)

        findings, degraded = run_guardian_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        # Verify step 1: tools were obtained from MCP client
        mock_get_tools.assert_called_once_with(mock_mcp_client)
        # Verify ReAct agent was created with the LLM
        mock_create_react.assert_called_once()
        call_args = mock_create_react.call_args
        assert call_args[0][0] is mock_llm
        # Verify agent was invoked
        mock_agent.invoke.assert_called_once()

    @patch("ia_forense.agents.specialists.guardian.create_react_agent")
    @patch("ia_forense.agents.specialists.guardian.get_langchain_tools")
    def test_step2_receives_evidence_and_produces_findings(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Step 2 receives evidence_summary from step 1 and produces FindingsList."""
        from ia_forense.agents.specialists.guardian import run_guardian_two_step

        mock_get_tools.return_value = [Mock()]

        evidence_text = (
            "Evidence: PUT /api/Products/:id lacks auth middleware. "
            "gitnexus_impact shows 5 upstream callers. blast_radius: Systemic. "
            "Data flow: HTTP PUT -> router -> changeProductChallenge -> db.update()"
        )
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [HumanMessage(content="start"), AIMessage(content=evidence_text)]
        }
        mock_create_react.return_value = mock_agent

        expected_findings = FindingsList(findings=[_make_valid_finding()])
        structured_llm = _bind_structured_output(mock_llm, expected_findings)

        findings, degraded = run_guardian_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        # Verify step 2: structured output was configured with FindingsList
        mock_llm.with_structured_output.assert_called_with(FindingsList)

        # Verify step 2 was invoked (evidence flows through the prompt chain)
        assert len(structured_llm.invoke_calls) == 1

        # Verify result is the findings list
        assert findings == expected_findings.findings
        assert len(findings) == 1
        assert degraded is False

    @patch("ia_forense.agents.specialists.guardian.create_react_agent")
    @patch("ia_forense.agents.specialists.guardian.get_langchain_tools")
    def test_blast_radius_populated_from_impact_evidence(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """blast_radius is populated when gitnexus_impact data is in evidence."""
        from ia_forense.agents.specialists.guardian import run_guardian_two_step

        mock_get_tools.return_value = [Mock()]

        evidence_text = (
            "gitnexus_impact(target='changeProductChallenge', direction='upstream') "
            "returned: 5 direct callers, risk_level=high, blast_radius=Systemic. "
            "Data flow: PUT -> router -> handler -> db"
        )
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content=evidence_text)]
        }
        mock_create_react.return_value = mock_agent

        finding_with_blast = _make_valid_finding(blast_radius="Systemic")
        expected = FindingsList(findings=[finding_with_blast])
        _bind_structured_output(mock_llm, expected)

        findings, degraded = run_guardian_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        assert findings[0].blast_radius == "Systemic"

    @patch("ia_forense.agents.specialists.guardian.create_react_agent")
    @patch("ia_forense.agents.specialists.guardian.get_langchain_tools")
    def test_empty_evidence_produces_empty_findings(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Empty evidence from step 1 -> empty FindingsList from step 2."""
        from ia_forense.agents.specialists.guardian import run_guardian_two_step

        mock_get_tools.return_value = [Mock()]

        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content="No verifiable traces found.")]
        }
        mock_create_react.return_value = mock_agent

        empty_findings = FindingsList(findings=[])
        _bind_structured_output(mock_llm, empty_findings)

        findings, degraded = run_guardian_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        assert findings == []
        assert degraded is False

    @patch("ia_forense.agents.specialists.guardian.create_react_agent")
    @patch("ia_forense.agents.specialists.guardian.get_langchain_tools")
    def test_no_tool_calls_still_proceeds_to_step2(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Agent returns no tool calls -> still proceeds to step 2."""
        from ia_forense.agents.specialists.guardian import run_guardian_two_step

        mock_get_tools.return_value = [Mock()]

        # Agent responds directly without using tools
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content="Heatmap shows no actionable findings.")]
        }
        mock_create_react.return_value = mock_agent

        empty_findings = FindingsList(findings=[])
        structured_llm = _bind_structured_output(mock_llm, empty_findings)

        findings, degraded = run_guardian_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        # Step 2 was still called
        assert len(structured_llm.invoke_calls) == 1
        assert findings == []


class TestGuardianTwoStepFallback:
    """Tests for Guardian fallback when MCP client raises."""

    @patch("ia_forense.agents.specialists.guardian.get_langchain_tools")
    def test_mcp_client_raises_falls_back_to_code_context(
        self, mock_get_tools, mock_llm, sample_heatmap, sample_threat_model,
    ):
        """When MCP client raises, falls back to code_context and degraded=True."""
        from ia_forense.agents.specialists.guardian import run_guardian_two_step

        mock_mcp_client = MagicMock()
        mock_get_tools.side_effect = RuntimeError("MCP subprocess crashed")

        fallback_findings = FindingsList(findings=[_make_valid_finding(blast_radius=None)])
        _bind_structured_output(mock_llm, fallback_findings)

        code_context = "def handler(req): db.query(f'SELECT * FROM users WHERE id={req.id}')"
        findings, degraded = run_guardian_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
            code_context=code_context,
        )

        assert degraded is True
        assert len(findings) == 1
        assert findings[0].blast_radius is None

    @patch("ia_forense.agents.specialists.guardian.create_react_agent")
    @patch("ia_forense.agents.specialists.guardian.get_langchain_tools")
    def test_normal_path_returns_degraded_false(
        self, mock_get_tools, mock_create_react, mock_llm, mock_mcp_client,
        sample_heatmap, sample_threat_model,
    ):
        """Normal two-step path returns degraded=False."""
        from ia_forense.agents.specialists.guardian import run_guardian_two_step

        mock_get_tools.return_value = [Mock()]
        mock_agent = Mock()
        mock_agent.invoke.return_value = {
            "messages": [AIMessage(content="Evidence gathered")]
        }
        mock_create_react.return_value = mock_agent

        expected = FindingsList(findings=[_make_valid_finding()])
        _bind_structured_output(mock_llm, expected)

        findings, degraded = run_guardian_two_step(
            mock_llm, mock_mcp_client, sample_heatmap, sample_threat_model,
        )

        assert degraded is False
        assert len(findings) == 1


class TestGuardianGatherPrompt:
    """Tests for the GUARDIAN_GATHER_PROMPT content."""

    def test_gather_prompt_contains_tool_strategy(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_GATHER_PROMPT
        assert "gitnexus_context" in GUARDIAN_GATHER_PROMPT
        assert "gitnexus_impact" in GUARDIAN_GATHER_PROMPT
        assert "gitnexus_read_file" in GUARDIAN_GATHER_PROMPT

    def test_gather_prompt_enforces_read_limit(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_GATHER_PROMPT
        assert "50" in GUARDIAN_GATHER_PROMPT

    def test_gather_prompt_requires_impact_before_blast_radius(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_GATHER_PROMPT
        assert "impact" in GUARDIAN_GATHER_PROMPT.lower()
        assert "blast_radius" in GUARDIAN_GATHER_PROMPT

    def test_gather_prompt_discards_unverifiable(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_GATHER_PROMPT
        assert "discard" in GUARDIAN_GATHER_PROMPT.lower() or "DISCARD" in GUARDIAN_GATHER_PROMPT

    def test_gather_prompt_does_not_contain_code_context(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_GATHER_PROMPT
        assert "{code_context}" not in GUARDIAN_GATHER_PROMPT

    def test_gather_prompt_does_not_contain_valid_files(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_GATHER_PROMPT
        assert "{valid_files}" not in GUARDIAN_GATHER_PROMPT


class TestGuardianFinalizePrompt:
    """Tests for the GUARDIAN_FINALIZE_PROMPT content."""

    def test_finalize_prompt_uses_evidence_summary(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_FINALIZE_PROMPT
        assert "{evidence_summary}" in GUARDIAN_FINALIZE_PROMPT

    def test_finalize_prompt_does_not_reference_tools(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_FINALIZE_PROMPT
        assert "gitnexus" not in GUARDIAN_FINALIZE_PROMPT.lower()
        assert "mcp" not in GUARDIAN_FINALIZE_PROMPT.lower()

    def test_finalize_prompt_references_findings_list(self):
        from ia_forense.agents.specialists.guardian import GUARDIAN_FINALIZE_PROMPT
        assert "finding" in GUARDIAN_FINALIZE_PROMPT.lower()
