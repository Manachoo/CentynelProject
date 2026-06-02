import pytest
from pydantic import ValidationError
from src.models.schema import AuditFinding, DataFlowTrace

def test_audit_finding_valid():
    finding = AuditFinding(
        vulnerability_type="SQL Injection",
        severity="Critical",
        data_flow_trace=[
            DataFlowTrace(
                file_path="src/app.py",
                line_number=42,
                code_snippet="query = f'SELECT * FROM users WHERE id = {user_id}'",
                description="Unsanitized user input concatenated into query string."
            )
        ],
        logical_poc="A user passing `1 OR 1=1` will dump the users table.",
        blast_radius=9,
        remediation="Use parameterized queries instead of string concatenation."
    )
    assert finding.vulnerability_type == "SQL Injection"

def test_audit_finding_missing_trace_fails():
    # Test missing field
    with pytest.raises(ValidationError):
        AuditFinding(
            vulnerability_type="SQL Injection",
            severity="Critical",
            # data_flow_trace omitted
            logical_poc="PoC",
            blast_radius=9,
            remediation="Fix it"
        )
        
    # Test empty trace list
    with pytest.raises(ValidationError):
        AuditFinding(
            vulnerability_type="SQL Injection",
            severity="Critical",
            data_flow_trace=[],  # Empty list should fail due to min_length=1
            logical_poc="PoC",
            blast_radius=9,
            remediation="Fix it"
        )
