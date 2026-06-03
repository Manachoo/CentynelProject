import pytest
from pydantic import ValidationError
from ia_forense.models.schema import AuditFinding

def test_audit_finding_valid():
    finding = AuditFinding(
        file_path="src/app.py",
        start_line=42,
        end_line=43,
        category="Injection",
        severity="Critical",
        blast_radius="Systemic",
        issue_title="SQL Injection in users query",
        data_flow_trace="1. user_input -> 2. db.query",
        proof_of_concept="A user passing `1 OR 1=1` will dump the users table.",
        evidence="Unsanitized user input concatenated into query string.",
        suggested_fix="query = 'SELECT * FROM users WHERE id = %s'\ncursor.execute(query, (user_id,))"
    )
    assert finding.category == "Injection"
    assert finding.blast_radius == "Systemic"

def test_audit_finding_missing_category_fails():
    with pytest.raises(ValidationError):
        AuditFinding(
            file_path="src/app.py",
            start_line=42,
            end_line=43,
            # category omitted
            severity="Critical",
            blast_radius="Systemic",
            issue_title="SQL Injection in users query",
            data_flow_trace="1. user_input -> 2. db.query",
            proof_of_concept="A user passing `1 OR 1=1` will dump the users table.",
            evidence="Unsanitized user input concatenated into query string.",
            suggested_fix="query = 'SELECT * FROM users WHERE id = %s'\ncursor.execute(query, (user_id,))"
        )

def test_audit_finding_invalid_blast_radius_fails():
    with pytest.raises(ValidationError):
        AuditFinding(
            file_path="src/app.py",
            start_line=42,
            end_line=43,
            category="Injection",
            severity="Critical",
            blast_radius="Worldwide", # Invalid
            issue_title="SQL Injection in users query",
            data_flow_trace="1. user_input -> 2. db.query",
            proof_of_concept="A user passing `1 OR 1=1` will dump the users table.",
            evidence="Unsanitized user input concatenated into query string.",
            suggested_fix="query = 'SELECT * FROM users WHERE id = %s'\ncursor.execute(query, (user_id,))"
        )


# ---------------------------------------------------------------------------
# data_flow_trace exemption tests (model_validator)
# ---------------------------------------------------------------------------

class TestDataFlowTraceExemption:
    """Verify the model_validator enforces data_flow_trace based on category."""

    BASE = {
        "file_path": "src/app.py",
        "start_line": 10,
        "end_line": 15,
        "severity": "Critical",
        "blast_radius": "Systemic",
        "issue_title": "Test finding",
        "proof_of_concept": "Attacker does X.",
        "evidence": "Technical explanation.",
        "suggested_fix": "Use parameterized queries.",
    }

    def test_data_leak_with_none_trace_is_valid(self):
        """Data Leak findings do NOT require data_flow_trace."""
        finding = AuditFinding(category="Data Leak", data_flow_trace=None, **self.BASE)
        assert finding.category == "Data Leak"
        assert finding.data_flow_trace is None

    def test_cryptographic_failure_with_none_trace_is_valid(self):
        """Cryptographic Failure findings do NOT require data_flow_trace."""
        finding = AuditFinding(category="Cryptographic Failure", data_flow_trace=None, **self.BASE)
        assert finding.category == "Cryptographic Failure"
        assert finding.data_flow_trace is None

    def test_injection_with_none_trace_raises(self):
        """Injection findings MUST include data_flow_trace."""
        with pytest.raises(ValidationError, match="data_flow_trace is required"):
            AuditFinding(category="Injection", data_flow_trace=None, **self.BASE)

    def test_injection_with_valid_trace_is_valid(self):
        """Injection findings with a valid data_flow_trace pass validation."""
        finding = AuditFinding(
            category="Injection",
            data_flow_trace="1. req.params.id -> 2. db.query(raw_sql)",
            **self.BASE,
        )
        assert finding.data_flow_trace is not None

    def test_broken_access_control_with_none_trace_raises(self):
        """Broken Access Control findings MUST include data_flow_trace."""
        with pytest.raises(ValidationError, match="data_flow_trace is required"):
            AuditFinding(category="Broken Access Control", data_flow_trace=None, **self.BASE)

    def test_race_condition_with_none_trace_raises(self):
        """Race Condition findings MUST include data_flow_trace."""
        with pytest.raises(ValidationError, match="data_flow_trace is required"):
            AuditFinding(category="Race Condition", data_flow_trace=None, **self.BASE)

    def test_trust_boundary_with_none_trace_raises(self):
        """Trust Boundary findings MUST include data_flow_trace."""
        with pytest.raises(ValidationError, match="data_flow_trace is required"):
            AuditFinding(category="Trust Boundary", data_flow_trace=None, **self.BASE)

    def test_data_leak_with_trace_also_valid(self):
        """Data Leak findings MAY include a data_flow_trace (not required but allowed)."""
        finding = AuditFinding(
            category="Data Leak",
            data_flow_trace="1. env.API_KEY -> 2. log.info(key)",
            **self.BASE,
        )
        assert finding.data_flow_trace is not None
