"""Integration tests for the orchestrator graph.

Tests the LangGraph StateGraph fan-out/fan-in topology, state management,
and end-to-end audit pipeline execution with mocked specialist agents.
"""

from unittest.mock import Mock, patch

import pytest
from langchain_core.language_models import BaseChatModel

from ia_forense.agents.orchestrator.graph import (
    OrchestratorState,
    _validate_findings,
    build_orchestrator_graph,
    compile_orchestrator,
    run_audit,
    _synthesize_node,
)
from ia_forense.models.schema import AuditFinding, FindingsList


@pytest.fixture
def mock_llm():
    """Create a mock LLM for testing.

    The structured output mock returns an empty FindingsList by default,
    which triggers the deterministic fallback in semantic dedup.
    """
    llm = Mock(spec=BaseChatModel)
    mock_structured_llm = Mock()
    llm.with_structured_output.return_value = mock_structured_llm
    mock_structured_llm.invoke.return_value = FindingsList(findings=[])
    return llm


@pytest.fixture
def sample_heatmap():
    """Sample SAST heatmap for testing."""
    return {
        "sast_findings": ["Potential SQL injection at src/app.py:42"],
        "hotspots": ["src/app.py", "src/controllers/"],
        "status": "completed",
    }


@pytest.fixture
def sample_code_context():
    """Sample code context for testing."""
    return """
    def get_user(user_id):
        query = f'SELECT * FROM users WHERE id = {user_id}'
        return db.execute(query)
    """


@pytest.fixture
def sample_findings():
    """Create sample findings for testing."""
    return [
        AuditFinding(
            file_path="src/app.py",
            start_line=42,
            end_line=43,
            category="Injection",
            severity="Critical",
            blast_radius="Systemic",
            issue_title="SQL Injection",
            data_flow_trace="1. user input",
            proof_of_concept="SQL injection via user_id parameter",
            evidence="Unsanitized input to SQL query",
            suggested_fix="Use parameterized queries",
        ),
        AuditFinding(
            file_path="src/api/users.py",
            start_line=15,
            end_line=16,
            category="Broken Access Control",
            severity="Warning",
            blast_radius="Modular",
            issue_title="IDOR",
            data_flow_trace="1. request data",
            proof_of_concept="Access other users' data by changing user_id",
            evidence="Direct object reference without ownership check",
            suggested_fix="Add ownership validation",
        ),
    ]


class TestOrchestratorGraphStructure:
    """Tests for the orchestrator graph topology and structure."""

    def test_build_orchestrator_graph_returns_state_graph(self, mock_llm):
        """Test that build_orchestrator_graph returns a StateGraph."""
        from langgraph.graph import StateGraph

        graph = build_orchestrator_graph(mock_llm)
        assert isinstance(graph, StateGraph)

    def test_graph_has_all_specialist_nodes(self, mock_llm):
        """Test that the graph contains guardian, hunter, and inquisitor nodes."""
        graph = build_orchestrator_graph(mock_llm)
        node_names = set(graph.nodes.keys())

        assert "guardian" in node_names
        assert "hunter" in node_names
        assert "inquisitor" in node_names

    def test_graph_has_synthesize_node(self, mock_llm):
        """Test that the graph contains the synthesize node."""
        graph = build_orchestrator_graph(mock_llm)
        node_names = set(graph.nodes.keys())

        assert "synthesize" in node_names

    def test_graph_compiles_successfully(self, mock_llm):
        """Test that the graph can be compiled without errors."""
        graph = build_orchestrator_graph(mock_llm)
        compiled = graph.compile()
        assert compiled is not None

    def test_compile_orchestrator_returns_compiled_graph(self, mock_llm):
        """Test that compile_orchestrator returns a compiled graph."""
        compiled = compile_orchestrator(mock_llm)
        assert compiled is not None


class TestOrchestratorFanOut:
    """Tests for the fan-out logic that launches specialists in parallel."""

    def test_start_connects_to_index_node(self, mock_llm):
        """Test that START connects to index_with_gitnexus node."""
        from langgraph.graph import START

        graph = build_orchestrator_graph(mock_llm)

        # Edges are tuples (source, target) on uncompiled StateGraph
        start_edges = [
            edge for edge in graph.edges if edge[0] == START
        ]

        target_nodes = {edge[1] for edge in start_edges}
        assert "index_with_gitnexus" in target_nodes

    def test_threat_modeling_fans_out_to_specialists(self, mock_llm):
        """Test that threat_modeling connects to all three specialist nodes."""
        graph = build_orchestrator_graph(mock_llm)

        tm_edges = [
            edge for edge in graph.edges if edge[0] == "threat_modeling"
        ]

        target_nodes = {edge[1] for edge in tm_edges}
        assert "guardian" in target_nodes
        assert "hunter" in target_nodes
        assert "inquisitor" in target_nodes

    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    def test_all_specialists_launched_from_threat_modeling(self, mock_index, mock_llm):
        """Test that all three specialists are launched from threat_modeling (parallel execution)."""
        from langgraph.graph import START

        graph = build_orchestrator_graph(mock_llm)
        compiled = graph.compile()

        # Get the graph structure
        graph_dict = compiled.get_graph()

        # Verify START has edge to index_with_gitnexus
        start_edges = [
            edge for edge in graph_dict.edges if edge.source == START
        ]
        start_targets = {edge.target for edge in start_edges}
        assert "index_with_gitnexus" in start_targets

        # Verify index_with_gitnexus has edge to threat_modeling
        index_edges = [
            edge for edge in graph_dict.edges if edge.source == "index_with_gitnexus"
        ]
        index_targets = {edge.target for edge in index_edges}
        assert "threat_modeling" in index_targets

        # Verify threat_modeling has edges to all three specialists
        tm_edges = [
            edge for edge in graph_dict.edges if edge.source == "threat_modeling"
        ]
        targets = {edge.target for edge in tm_edges}
        assert len(targets) == 3
        assert targets == {"guardian", "hunter", "inquisitor"}


class TestOrchestratorFanIn:
    """Tests for the fan-in logic that collects findings from specialists."""

    def test_fan_in_edges_to_synthesize(self, mock_llm):
        """Test that all specialist nodes connect to synthesize."""
        graph = build_orchestrator_graph(mock_llm)

        # Check edges to synthesize
        synthesize_edges = [
            edge for edge in graph.edges if edge[1] == "synthesize"
        ]

        source_nodes = {edge[0] for edge in synthesize_edges}
        assert "guardian" in source_nodes
        assert "hunter" in source_nodes
        assert "inquisitor" in source_nodes

    def test_synthesize_connects_to_end(self, mock_llm):
        """Test that synthesize node connects to END."""
        from langgraph.graph import END

        graph = build_orchestrator_graph(mock_llm)

        # Check edge from synthesize to END
        end_edges = [
            edge for edge in graph.edges if edge[1] == END
        ]

        source_nodes = {edge[0] for edge in end_edges}
        assert "synthesize" in source_nodes

    def test_synthesize_node_generates_report(self, sample_findings):
        """Test that _synthesize_node generates a report from findings."""
        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "findings": sample_findings,
            "report": "",
        }

        result = _synthesize_node(state)

        assert "report" in result
        assert "# Security Audit Report" in result["report"]
        assert "SQL Injection" in result["report"]
        assert "IDOR" in result["report"]

    def test_synthesize_node_handles_empty_findings(self):
        """Test that _synthesize_node handles empty findings list."""
        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "findings": [],
            "report": "",
        }

        result = _synthesize_node(state)

        assert "report" in result
        assert "No vulnerabilities found" in result["report"]


class TestOrchestratorStateManagement:
    """Tests for state management and the findings reducer."""

    def test_findings_uses_add_reducer(self):
        """Test that findings field uses operator.add for aggregation."""
        from operator import add
        from typing import get_type_hints

        hints = get_type_hints(OrchestratorState, include_extras=True)

        # Check that findings has Annotated type with operator.add
        findings_annotation = hints.get("findings")
        assert findings_annotation is not None

        # Extract metadata from Annotated
        if hasattr(findings_annotation, "__metadata__"):
            assert add in findings_annotation.__metadata__

    def test_state_accumulates_findings(self, sample_findings):
        """Test that findings accumulate from multiple specialist nodes."""
        from operator import add as op_add

        initial_findings: list = []

        # Simulate guardian returning one finding
        guardian_update = [sample_findings[0]]

        # Simulate hunter returning another finding
        hunter_update = [sample_findings[1]]

        # The reducer should accumulate these
        accumulated = op_add(initial_findings, guardian_update)
        accumulated = op_add(accumulated, hunter_update)

        assert len(accumulated) == 2
        assert sample_findings[0] in accumulated
        assert sample_findings[1] in accumulated


class TestOrchestratorEndToEnd:
    """End-to-end tests for the orchestrator pipeline."""

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_run_audit_returns_state_with_report(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that run_audit returns a state dict with a Markdown report."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]  # Duplicate

        result = run_audit(mock_llm, sample_heatmap, sample_code_context)

        assert isinstance(result, dict)
        assert "report" in result
        assert "# Security Audit Report" in result["report"]
        assert len(result["report"]) > 0

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_run_audit_calls_all_specialists(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that run_audit invokes all three specialist agents."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        run_audit(mock_llm, sample_heatmap, sample_code_context)

        # Verify all specialists were called with threat_model kwarg
        mock_guardian.assert_called_once_with(
            mock_llm, sample_heatmap, sample_code_context,
            valid_files=[], threat_model={},
        )
        mock_hunter.assert_called_once_with(
            mock_llm, sample_heatmap, sample_code_context,
            valid_files=[], threat_model={},
        )
        mock_inquisitor.assert_called_once_with(
            mock_llm, sample_heatmap, sample_code_context,
            valid_files=[], threat_model={},
        )

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_run_audit_deduplicates_findings(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that run_audit deduplicates findings in the final report."""
        # All specialists return the same finding (duplicates)
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[0]]
        mock_inquisitor.return_value = [sample_findings[0]]

        result = run_audit(mock_llm, sample_heatmap, sample_code_context)
        report = result["report"]

        # Report should mention deduplication
        assert "after deduplication from 3 raw" in report

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_run_audit_sorts_by_blast_radius(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that run_audit sorts findings by blast_radius descending."""
        # Return findings with different blast radii
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[1]]  # blast_radius=Modular
        mock_hunter.return_value = [sample_findings[0]]  # blast_radius=Systemic
        mock_inquisitor.return_value = [sample_findings[1]]  # blast_radius=Modular

        result = run_audit(mock_llm, sample_heatmap, sample_code_context)
        report = result["report"]

        # SQL Injection (Systemic) should appear before IDOR (Modular)
        sqli_pos = report.find("SQL Injection")
        idor_pos = report.find("IDOR")

        assert sqli_pos < idor_pos

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_run_audit_collects_findings_in_state(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that run_audit accumulates all findings in the final state."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        result = run_audit(mock_llm, sample_heatmap, sample_code_context)

        # findings should have 3 entries (one from each specialist)
        assert "findings" in result
        assert len(result["findings"]) == 3

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_run_audit_variable_length_accumulation(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that run_audit correctly accumulates lists of variable lengths (0, 1, N)."""
        # Guardian = 2, Hunter = 1, Inquisitor = 0
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0], sample_findings[1]]
        mock_hunter.return_value = [sample_findings[0]]
        mock_inquisitor.return_value = []

        result = run_audit(mock_llm, sample_heatmap, sample_code_context)

        assert "findings" in result
        assert len(result["findings"]) == 3

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_run_audit_with_minimal_findings(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
    ):
        """Test that run_audit handles minimal valid findings."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        minimal_finding = AuditFinding(
            file_path="test.py",
            start_line=1,
            end_line=2,
            category="Data Leak",
            severity="Suggestion",
            blast_radius="Isolated",
            issue_title="Info",
            data_flow_trace=None,
            proof_of_concept="No exploitable issue found.",
            evidence="No issues detected.",
            suggested_fix="No action needed.",
        )

        mock_guardian.return_value = [minimal_finding]
        mock_hunter.return_value = [minimal_finding]
        mock_inquisitor.return_value = [minimal_finding]

        result = run_audit(mock_llm, sample_heatmap, sample_code_context)

        assert "# Security Audit Report" in result["report"]
        assert isinstance(result["report"], str)


class TestOrchestratorGraphExecution:
    """Tests for graph execution and state transitions."""

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_graph_executes_all_nodes(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that the graph executes all nodes in the correct order."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        compiled = compile_orchestrator(mock_llm)

        final_state = compiled.invoke({
            "heatmap": sample_heatmap,
            "code_context": sample_code_context,
            "threat_model": {},
            "findings": [],
            "report": "",
        })

        # Verify final state has report
        assert "report" in final_state
        assert len(final_state["report"]) > 0

        # Verify findings were accumulated
        assert len(final_state["findings"]) == 3

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_graph_state_transitions(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that state transitions follow the expected topology."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        compiled = compile_orchestrator(mock_llm)

        final_state = compiled.invoke({
            "heatmap": sample_heatmap,
            "code_context": sample_code_context,
            "threat_model": {},
            "findings": [],
            "report": "",
        })

        # After execution:
        # - findings should have 3 entries (one from each specialist)
        # - report should be generated
        assert len(final_state["findings"]) == 3
        assert final_state["report"] != ""
        assert "# Security Audit Report" in final_state["report"]

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_graph_handles_specialist_failure_gracefully(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Test that the graph continues even if one specialist fails."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.side_effect = RuntimeError("LLM API error")
        mock_inquisitor.return_value = [sample_findings[1]]

        compiled = compile_orchestrator(mock_llm)

        final_state = compiled.invoke({
            "heatmap": sample_heatmap,
            "code_context": sample_code_context,
            "threat_model": {},
            "findings": [],
            "report": "",
        })

        # Guardian and Inquisitor findings should still be present
        assert len(final_state["findings"]) == 2
        assert final_state["report"] != ""


class TestOnNodeCompleteCallback:
    """Tests for the optional on_node_complete progress callback."""

    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_callback_called_for_each_node(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_index,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Callback should fire once per node (index, threat_modeling, guardian, hunter, inquisitor, synthesize)."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        callback = Mock()
        run_audit(
            mock_llm, sample_heatmap, sample_code_context,
            on_node_complete=callback,
        )

        # index + threat_modeling + 3 specialists + 1 synthesize = 6 calls
        assert callback.call_count == 6

        called_nodes = {call.args[0] for call in callback.call_args_list}
        assert called_nodes == {"index_with_gitnexus", "threat_modeling", "guardian", "hunter", "inquisitor", "synthesize"}

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_callback_receives_result_dict(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Each callback invocation should receive (node_name, result_dict)."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        callback = Mock()
        run_audit(
            mock_llm, sample_heatmap, sample_code_context,
            on_node_complete=callback,
        )

        for call in callback.call_args_list:
            node_name, result = call.args
            assert isinstance(node_name, str)
            assert isinstance(result, dict)

        # Check synthesize callback has 'report' key
        synthesize_calls = [c for c in callback.call_args_list if c.args[0] == "synthesize"]
        assert len(synthesize_calls) == 1
        assert "report" in synthesize_calls[0].args[1]

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_no_callback_by_default(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Without on_node_complete, run_audit should work normally (backward compat)."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        # No callback — must not raise
        result = run_audit(mock_llm, sample_heatmap, sample_code_context)
        assert "report" in result

    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_none_callback_same_as_default(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Explicitly passing None should behave the same as omitting the parameter."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.return_value = [sample_findings[1]]
        mock_inquisitor.return_value = [sample_findings[0]]

        result = run_audit(
            mock_llm, sample_heatmap, sample_code_context,
            on_node_complete=None,
        )
        assert "report" in result
        assert len(result["findings"]) == 3

    def test_build_orchestrator_graph_accepts_callback(self, mock_llm):
        """build_orchestrator_graph should accept on_node_complete parameter."""
        callback = Mock()
        graph = build_orchestrator_graph(mock_llm, on_node_complete=callback)
        assert graph is not None

    def test_compile_orchestrator_accepts_callback(self, mock_llm):
        """compile_orchestrator should accept on_node_complete parameter."""
        callback = Mock()
        compiled = compile_orchestrator(mock_llm, on_node_complete=callback)
        assert compiled is not None

    @patch("ia_forense.agents.orchestrator.graph.index_repo", return_value=False)
    @patch("ia_forense.agents.orchestrator.graph.run_threat_modeling")
    @patch("ia_forense.agents.orchestrator.graph.run_guardian")
    @patch("ia_forense.agents.orchestrator.graph.run_hunter")
    @patch("ia_forense.agents.orchestrator.graph.run_inquisitor")
    def test_callback_called_even_on_specialist_failure(
        self,
        mock_inquisitor,
        mock_hunter,
        mock_guardian,
        mock_threat_modeling,
        mock_index,
        mock_llm,
        sample_heatmap,
        sample_code_context,
        sample_findings,
    ):
        """Callback should fire even when a specialist fails (it returns empty findings)."""
        mock_threat_modeling.return_value = {"threat_model": {}}
        mock_guardian.return_value = [sample_findings[0]]
        mock_hunter.side_effect = RuntimeError("LLM error")
        mock_inquisitor.return_value = [sample_findings[1]]

        callback = Mock()
        run_audit(
            mock_llm, sample_heatmap, sample_code_context,
            on_node_complete=callback,
        )

        # All 6 nodes still execute (hunter returns empty findings on failure)
        assert callback.call_count == 6
        hunter_calls = [c for c in callback.call_args_list if c.args[0] == "hunter"]
        assert len(hunter_calls) == 1
        assert hunter_calls[0].args[1] == {"findings": []}


# ---------------------------------------------------------------------------
# _validate_findings tests (file path existence check)
# ---------------------------------------------------------------------------

class TestValidateFindings:
    """Tests for _validate_findings — file path existence check in synthesizer."""

    def _make_finding(self, file_path: str) -> AuditFinding:
        return AuditFinding(
            file_path=file_path,
            start_line=1,
            end_line=2,
            category="Data Leak",
            severity="Warning",
            blast_radius="Isolated",
            issue_title="Test finding for validation",
            data_flow_trace=None,
            proof_of_concept="Test proof of concept.",
            evidence="Test evidence description.",
            suggested_fix="Test suggested fix.",
        )

    def test_drops_finding_with_nonexistent_file(self):
        """Findings with file_path not in valid_files are dropped."""
        findings = [self._make_finding("src/nonexistent.py")]
        valid_files = ["src/app.py", "src/utils.py"]

        result = _validate_findings(findings, valid_files)
        assert len(result) == 0

    def test_preserves_finding_with_valid_file(self):
        """Findings with file_path in valid_files are preserved."""
        findings = [self._make_finding("src/app.py")]
        valid_files = ["src/app.py", "src/utils.py"]

        result = _validate_findings(findings, valid_files)
        assert len(result) == 1
        assert result[0].file_path == "src/app.py"

    def test_mixed_valid_and_invalid_findings(self):
        """Only findings with valid file paths are kept."""
        findings = [
            self._make_finding("src/app.py"),
            self._make_finding("src/fake.py"),
            self._make_finding("src/utils.py"),
        ]
        valid_files = ["src/app.py", "src/utils.py"]

        result = _validate_findings(findings, valid_files)
        assert len(result) == 2
        paths = {f.file_path for f in result}
        assert paths == {"src/app.py", "src/utils.py"}

    def test_empty_valid_files_passes_through(self):
        """When valid_files is empty, all findings pass through (no validation)."""
        findings = [self._make_finding("src/anything.py")]
        result = _validate_findings(findings, [])
        assert len(result) == 1

    def test_logs_warning_for_dropped_finding(self, caplog):
        """Dropping a finding logs a warning with the invalid path."""
        import logging

        findings = [self._make_finding("src/nonexistent.py")]
        valid_files = ["src/app.py"]

        with caplog.at_level(logging.WARNING):
            result = _validate_findings(findings, valid_files)

        assert len(result) == 0
        assert "src/nonexistent.py" in caplog.text

    def test_synthesize_node_validates_findings(self, sample_findings):
        """_synthesize_node drops findings with invalid file paths before report."""
        state: OrchestratorState = {
            "heatmap": {},
            "code_context": "",
            "valid_files": ["src/app.py"],  # Only src/app.py is valid
            "findings": sample_findings,  # Contains src/app.py and src/api/users.py
            "report": "",
        }

        result = _synthesize_node(state)
        # src/api/users.py finding should be dropped
        assert "IDOR" not in result["report"]
        assert "SQL Injection" in result["report"]
