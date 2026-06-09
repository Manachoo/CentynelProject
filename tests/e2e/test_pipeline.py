import os
import pytest
from unittest.mock import MagicMock
from ia_forense.pipeline.ingest import IngestionPipeline
from ia_forense.agents.orchestrator.graph import run_audit

# Mock LLM for the E2E test
class MockLLM(MagicMock):
    def with_structured_output(self, schema):
        from langchain_core.runnables import RunnableLambda
        from ia_forense.models.schema import AuditFinding, FindingsList
        
        def invoke_mock(*args, **kwargs):
            return FindingsList(findings=[AuditFinding(
                file_path="src/db.py",
                start_line=10,
                end_line=10,
                category="Injection",
                severity="Critical",
                blast_radius="Systemic",
                issue_title="Mocked SQLi",
                data_flow_trace="1. Sink",
                proof_of_concept="Proof of concept",
                evidence="Unsanitized query",
                suggested_fix="use parameterized"
            )])
            
        return RunnableLambda(invoke_mock)

def test_e2e_pipeline_and_cleanup():
    repo_url = "https://github.com/octocat/Hello-World.git"
    workspace_path = None
    
    # 4.3 Verify temporary workspace cleanup
    with IngestionPipeline(repo_url=repo_url) as pipeline:
        workspace_path = pipeline.workspace_path
        
        # Assert directory exists while in context
        assert os.path.exists(workspace_path)
        
        heatmap = pipeline.generate_sast_heatmap()
        
        llm = MockLLM()
        result = run_audit(
            llm=llm,
            heatmap=heatmap,
            code_context="Mocked code context"
        )
        
        report = result.get("report", "")
        
        # 4.2 Verify Markdown report structure
        assert "# Security Audit Report" in report or "Mocked SQLi" in report
        assert "vulnerability" in report.lower() or "finding" in report.lower()

    # Verify temp dir is absolutely purged
    assert not os.path.exists(workspace_path), f"Workspace {workspace_path} was not purged!"
