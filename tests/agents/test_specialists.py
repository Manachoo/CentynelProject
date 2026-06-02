"""Unit tests for specialist agents.

Tests the Guardian, Hunter, and Inquisitor agents with mocked LLM outputs
to verify structured output mapping and error handling.
"""

from unittest.mock import Mock

import pytest
from langchain_core.language_models import BaseChatModel

from src.agents.specialists.guardian import create_guardian_agent, run_guardian
from src.agents.specialists.hunter import create_hunter_agent, run_hunter
from src.agents.specialists.inquisitor import create_inquisitor_agent, run_inquisitor
from src.models.schema import AuditFinding, DataFlowTrace


def _make_valid_finding(vuln_type="SQL Injection", severity="Critical", blast_radius=9):
    """Helper to create a valid AuditFinding for testing."""
    return AuditFinding(
        vulnerability_type=vuln_type,
        severity=severity,
        data_flow_trace=[
            DataFlowTrace(
                file_path="src/app.py",
                line_number=42,
                code_snippet="query = f'SELECT * FROM users WHERE id = {user_id}'",
                description="Unsanitized user input concatenated into SQL query"
            )
        ],
        logical_poc="Attacker sends user_id=1 OR 1=1 to dump the users table",
        blast_radius=blast_radius,
        remediation="Use parameterized queries instead of string concatenation"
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
        """Test that create_guardian_agent binds AuditFinding schema."""
        create_guardian_agent(mock_llm)
        mock_llm.with_structured_output.assert_called_once_with(AuditFinding)

    def test_guardian_agent_with_custom_prompt(self, mock_llm):
        """Test Guardian agent with a custom prompt template."""
        from langchain_core.prompts import ChatPromptTemplate

        custom_prompt = ChatPromptTemplate.from_messages([
            ("system", "Custom system prompt"),
            ("human", "Custom human prompt with {heatmap} and {code_context}")
        ])

        chain = create_guardian_agent(mock_llm, prompt=custom_prompt)
        assert chain is not None


class TestHunterAgent:
    """Tests for the Hunter specialist agent."""

    def test_create_hunter_agent_calls_structured_output(self, mock_llm):
        """Test that create_hunter_agent binds AuditFinding schema."""
        create_hunter_agent(mock_llm)
        mock_llm.with_structured_output.assert_called_with(AuditFinding)


class TestInquisitorAgent:
    """Tests for the Inquisitor specialist agent."""

    def test_create_inquisitor_agent_calls_structured_output(self, mock_llm):
        """Test that create_inquisitor_agent binds AuditFinding schema."""
        create_inquisitor_agent(mock_llm)
        mock_llm.with_structured_output.assert_called_with(AuditFinding)


class TestAgentStructuredOutput:
    """Tests for structured output validation across all agents."""

    def test_all_agents_use_same_schema(self):
        """Verify all three agents use the AuditFinding schema."""
        llm = Mock(spec=BaseChatModel)
        mock_structured_llm = Mock()
        llm.with_structured_output.return_value = mock_structured_llm

        create_guardian_agent(llm)
        create_hunter_agent(llm)
        create_inquisitor_agent(llm)

        # All three should have called with_structured_output with AuditFinding
        assert llm.with_structured_output.call_count == 3
        for call in llm.with_structured_output.call_args_list:
            assert call[0][0] == AuditFinding

    def test_agent_chain_is_runnable_sequence(self, mock_llm):
        """Test that agents produce a RunnableSequence (prompt | structured_llm)."""
        from langchain_core.runnables import RunnableSequence
        chain = create_guardian_agent(mock_llm)
        assert isinstance(chain, RunnableSequence)
