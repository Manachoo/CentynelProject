"""Unit tests for specialist agents.

Tests the Guardian, Hunter, and Inquisitor agents with mocked LLM outputs
to verify structured output mapping and error handling.
"""

from unittest.mock import Mock, patch

import pytest
from langchain_core.language_models import BaseChatModel

from ia_forense.agents.specialists.guardian import (
    GUARDIAN_SYSTEM_PROMPT,
    GUARDIAN_HUMAN_PROMPT,
    create_guardian_agent,
    run_guardian,
)
from ia_forense.agents.specialists.hunter import (
    HUNTER_SYSTEM_PROMPT,
    HUNTER_HUMAN_PROMPT,
    create_hunter_agent,
    run_hunter,
)
from ia_forense.agents.specialists.inquisitor import (
    INQUISITOR_SYSTEM_PROMPT,
    INQUISITOR_HUMAN_PROMPT,
    create_inquisitor_agent,
    run_inquisitor,
)
from ia_forense.agents.prompts.anti_hallucination import (
    ANTI_HALLUCINATION_BLOCK,
    format_file_inventory,
)
from ia_forense.models.schema import AuditFinding, FindingsList


def _make_valid_finding(vuln_type="Injection", severity="Critical", blast_radius="Systemic"):
    """Helper to create a valid AuditFinding for testing."""
    return AuditFinding(
        file_path="src/app.py",
        start_line=42,
        end_line=43,
        category="Injection",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="SQL Injection",
        data_flow_trace="1. source -> 2. sink",
        proof_of_concept="Attacker sends user_id=1 OR 1=1 to dump the users table",
        evidence="Unsanitized user input concatenated into SQL query",
        suggested_fix="Use parameterized queries instead of string concatenation"
    )


@pytest.fixture
def mock_llm():
    """Create a mock LLM."""
    llm = Mock(spec=BaseChatModel)
    mock_structured_llm = Mock()
    llm.with_structured_output.return_value = mock_structured_llm
    return llm


@pytest.fixture
def sample_heatmap():
    """Sample SAST heatmap for testing."""
    return {
        "sast_findings": ["Potential SQL injection at src/app.py:42"],
        "hotspots": ["src/app.py", "src/controllers/"],
        "status": "completed"
    }


@pytest.fixture
def sample_code_context():
    """Sample code context for testing."""
    return """
    def get_user(user_id):
        query = f'SELECT * FROM users WHERE id = {user_id}'
        return db.execute(query)
    """


class TestGuardianAgent:
    """Tests for the Guardian specialist agent."""

    def test_create_guardian_agent_calls_structured_output(self, mock_llm):
        """Test that create_guardian_agent binds FindingsList schema."""
        create_guardian_agent(mock_llm)
        mock_llm.with_structured_output.assert_called_once_with(FindingsList)

    def test_guardian_agent_with_custom_prompt(self, mock_llm):
        """Test Guardian agent with a custom prompt template."""
        from langchain_core.prompts import ChatPromptTemplate

        custom_prompt = ChatPromptTemplate.from_messages([
            ("system", "Custom system prompt"),
            ("human", "Custom human prompt with {heatmap} and {code_context}")
        ])

        chain = create_guardian_agent(mock_llm, prompt=custom_prompt)
        assert chain is not None

    @pytest.mark.parametrize("num_findings", [0, 1, 3])
    @patch("ia_forense.agents.specialists.guardian.create_guardian_agent")
    def test_run_guardian_unwraps_findings_list(self, mock_create, num_findings):
        """Test run_guardian unwraps the FindingsList returned by the chain."""
        findings = [_make_valid_finding() for _ in range(num_findings)]
        mock_findings_list = FindingsList(findings=findings)
        
        mock_chain = Mock()
        mock_chain.invoke.return_value = mock_findings_list
        mock_create.return_value = mock_chain
        
        result = run_guardian(Mock(), {}, "context")
        assert len(result) == num_findings
        # run_guardian tags every emitted finding with its specialist identity (PR2).
        assert all(f.agent == "guardian" for f in result)
        # Tagging must not disturb any other field emitted by the LLM.
        assert [f.model_copy(update={"agent": None}) for f in result] == findings


class TestHunterAgent:
    """Tests for the Hunter specialist agent."""

    def test_create_hunter_agent_calls_structured_output(self, mock_llm):
        """Test that create_hunter_agent binds FindingsList schema."""
        create_hunter_agent(mock_llm)
        mock_llm.with_structured_output.assert_called_with(FindingsList)

    @pytest.mark.parametrize("num_findings", [0, 1, 3])
    @patch("ia_forense.agents.specialists.hunter.create_hunter_agent")
    def test_run_hunter_unwraps_findings_list(self, mock_create, num_findings):
        """Test run_hunter unwraps the FindingsList returned by the chain."""
        findings = [_make_valid_finding() for _ in range(num_findings)]
        mock_findings_list = FindingsList(findings=findings)
        
        mock_chain = Mock()
        mock_chain.invoke.return_value = mock_findings_list
        mock_create.return_value = mock_chain
        
        result = run_hunter(Mock(), {}, "context")
        assert len(result) == num_findings
        # run_hunter tags every emitted finding with its specialist identity (PR2).
        assert all(f.agent == "hunter" for f in result)
        # Tagging must not disturb any other field emitted by the LLM.
        assert [f.model_copy(update={"agent": None}) for f in result] == findings


class TestInquisitorAgent:
    """Tests for the Inquisitor specialist agent."""

    def test_create_inquisitor_agent_calls_structured_output(self, mock_llm):
        """Test that create_inquisitor_agent binds FindingsList schema."""
        create_inquisitor_agent(mock_llm)
        mock_llm.with_structured_output.assert_called_with(FindingsList)

    @pytest.mark.parametrize("num_findings", [0, 1, 3])
    @patch("ia_forense.agents.specialists.inquisitor.create_inquisitor_agent")
    def test_run_inquisitor_unwraps_findings_list(self, mock_create, num_findings):
        """Test run_inquisitor unwraps the FindingsList returned by the chain."""
        findings = [_make_valid_finding() for _ in range(num_findings)]
        mock_findings_list = FindingsList(findings=findings)
        
        mock_chain = Mock()
        mock_chain.invoke.return_value = mock_findings_list
        mock_create.return_value = mock_chain
        
        result = run_inquisitor(Mock(), {}, "context")
        assert len(result) == num_findings
        # run_inquisitor tags every emitted finding with its specialist identity (PR2).
        assert all(f.agent == "inquisitor" for f in result)
        # Tagging must not disturb any other field emitted by the LLM.
        assert [f.model_copy(update={"agent": None}) for f in result] == findings


class TestAgentStructuredOutput:
    """Tests for structured output validation across all agents."""

    def test_all_agents_use_same_schema(self):
        """Verify all three agents use the FindingsList schema."""
        llm = Mock(spec=BaseChatModel)
        mock_structured_llm = Mock()
        llm.with_structured_output.return_value = mock_structured_llm

        create_guardian_agent(llm)
        create_hunter_agent(llm)
        create_inquisitor_agent(llm)

        # All three should have called with_structured_output with FindingsList
        assert llm.with_structured_output.call_count == 3
        for call in llm.with_structured_output.call_args_list:
            assert call[0][0] == FindingsList

    def test_agent_chain_is_runnable_sequence(self, mock_llm):
        """Test that agents produce a RunnableSequence (prompt | structured_llm)."""
        from langchain_core.runnables import RunnableSequence
        chain = create_guardian_agent(mock_llm)
        assert isinstance(chain, RunnableSequence)


# ---------------------------------------------------------------------------
# Anti-hallucination block inclusion tests
# ---------------------------------------------------------------------------

class TestAntiHallucinationBlockInclusion:
    """Verify all agents include the shared ANTI_HALLUCINATION_BLOCK."""

    def test_guardian_system_prompt_contains_block(self):
        """Guardian system prompt includes the anti-hallucination block."""
        assert ANTI_HALLUCINATION_BLOCK in GUARDIAN_SYSTEM_PROMPT

    def test_hunter_system_prompt_contains_block(self):
        """Hunter system prompt includes the anti-hallucination block."""
        assert ANTI_HALLUCINATION_BLOCK in HUNTER_SYSTEM_PROMPT

    def test_inquisitor_system_prompt_contains_block(self):
        """Inquisitor system prompt includes the anti-hallucination block."""
        assert ANTI_HALLUCINATION_BLOCK in INQUISITOR_SYSTEM_PROMPT

    def test_guardian_human_prompt_has_valid_files_placeholder(self):
        """Guardian human prompt includes {valid_files} placeholder."""
        assert "{valid_files}" in GUARDIAN_HUMAN_PROMPT

    def test_hunter_human_prompt_has_valid_files_placeholder(self):
        """Hunter human prompt includes {valid_files} placeholder."""
        assert "{valid_files}" in HUNTER_HUMAN_PROMPT

    def test_inquisitor_human_prompt_has_valid_files_placeholder(self):
        """Inquisitor human prompt includes {valid_files} placeholder."""
        assert "{valid_files}" in INQUISITOR_HUMAN_PROMPT


class TestFormatFileInventory:
    """Tests for the format_file_inventory helper."""

    def test_formats_paths_as_list(self):
        """Formatted inventory contains each path as a bullet."""
        result = format_file_inventory(["src/app.py", "src/utils.py"])
        assert "- src/app.py" in result
        assert "- src/utils.py" in result

    def test_empty_inventory_shows_warning(self):
        """Empty inventory returns a warning message."""
        result = format_file_inventory([])
        assert "No valid source files" in result
        assert "Do NOT produce any file-specific findings" in result

    def test_inventory_has_header(self):
        """Formatted inventory includes a header section."""
        result = format_file_inventory(["src/app.py"])
        assert "Valid File Inventory" in result
