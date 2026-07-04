import json

import pytest
from pydantic import ValidationError
from ia_forense.models.schema import AuditFinding, FindingsList, ThreatModel, _PLACEHOLDER_BLOCKLIST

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


# ---------------------------------------------------------------------------
# Placeholder rejection tests (field_validator)
# ---------------------------------------------------------------------------

class TestPlaceholderRejection:
    """Verify field_validator rejects known placeholder values."""

    BASE = {
        "start_line": 10,
        "end_line": 15,
        "category": "Data Leak",
        "severity": "Critical",
        "blast_radius": "Systemic",
        "data_flow_trace": None,
        "proof_of_concept": "Attacker does X to exploit.",
        "evidence": "Technical explanation here.",
        "suggested_fix": "Use parameterized queries.",
    }

    def _make_kwargs(self, **overrides):
        """Build kwargs dict with defaults, allowing overrides."""
        kwargs = {**self.BASE}
        kwargs.update(overrides)
        return kwargs

    @pytest.mark.parametrize("placeholder", sorted(_PLACEHOLDER_BLOCKLIST))
    def test_placeholder_rejected_in_issue_title(self, placeholder):
        """Each blocklisted placeholder value is rejected in issue_title."""
        with pytest.raises(ValidationError, match="Placeholder value"):
            AuditFinding(**self._make_kwargs(
                file_path="src/app.py",
                issue_title=placeholder,
            ))

    @pytest.mark.parametrize("placeholder", sorted(_PLACEHOLDER_BLOCKLIST))
    def test_placeholder_rejected_in_file_path(self, placeholder):
        """Each blocklisted placeholder value is rejected in file_path."""
        with pytest.raises(ValidationError, match="Placeholder value"):
            AuditFinding(**self._make_kwargs(
                file_path=placeholder,
                issue_title="Valid finding title",
            ))

    @pytest.mark.parametrize("placeholder", sorted(_PLACEHOLDER_BLOCKLIST))
    def test_placeholder_rejected_in_evidence(self, placeholder):
        """Each blocklisted placeholder value is rejected in evidence."""
        with pytest.raises(ValidationError, match="Placeholder value"):
            AuditFinding(**self._make_kwargs(
                file_path="src/app.py",
                issue_title="Valid finding title",
                evidence=placeholder,
            ))

    @pytest.mark.parametrize("placeholder", sorted(_PLACEHOLDER_BLOCKLIST))
    def test_placeholder_rejected_case_insensitive(self, placeholder):
        """Placeholder rejection is case-insensitive."""
        with pytest.raises(ValidationError, match="Placeholder value"):
            AuditFinding(**self._make_kwargs(
                file_path="src/app.py",
                issue_title=placeholder.upper(),
            ))

    def test_valid_content_passes(self):
        """Valid non-placeholder content passes validation."""
        finding = AuditFinding(**self._make_kwargs(
            file_path="src/app.py",
            issue_title="SQL Injection in login endpoint",
        ))
        assert finding.issue_title == "SQL Injection in login endpoint"

    def test_empty_string_rejected(self):
        """Empty strings are rejected by the placeholder validator."""
        with pytest.raises(ValidationError, match="non-empty string"):
            AuditFinding(**self._make_kwargs(
                file_path="src/app.py",
                issue_title="",
            ))

    def test_whitespace_only_rejected(self):
        """Whitespace-only strings are rejected."""
        with pytest.raises(ValidationError, match="non-empty string"):
            AuditFinding(**self._make_kwargs(
                file_path="src/app.py",
                issue_title="   ",
            ))


# ---------------------------------------------------------------------------
# min_length enforcement tests
# ---------------------------------------------------------------------------

class TestMinLengthEnforcement:
    """Verify min_length=3 is enforced on key fields."""

    BASE = {
        "start_line": 10,
        "end_line": 15,
        "category": "Data Leak",
        "severity": "Critical",
        "blast_radius": "Systemic",
        "data_flow_trace": None,
        "proof_of_concept": "Attacker does X to exploit.",
        "evidence": "Technical explanation here.",
        "suggested_fix": "Use parameterized queries.",
    }

    def test_file_path_min_length_rejects_short(self):
        """file_path shorter than 3 chars is rejected."""
        with pytest.raises(ValidationError):
            AuditFinding(file_path="ab", issue_title="Valid title here", **self.BASE)

    def test_issue_title_min_length_rejects_short(self):
        """issue_title shorter than 3 chars is rejected."""
        with pytest.raises(ValidationError):
            AuditFinding(file_path="src/app.py", issue_title="ab", **self.BASE)

    def test_valid_min_length_passes(self):
        """Fields with exactly 3 chars pass validation."""
        finding = AuditFinding(
            file_path="a.py",  # 4 chars, valid
            issue_title="SQL",  # 3 chars, valid
            **self.BASE,
        )
        assert finding.issue_title == "SQL"


# ---------------------------------------------------------------------------
# FindingsList tests
# ---------------------------------------------------------------------------

class TestFindingsList:
    """Verify FindingsList wrapper model."""

    BASE = {
        "file_path": "src/app.py",
        "start_line": 10,
        "end_line": 15,
        "category": "Data Leak",
        "severity": "Critical",
        "blast_radius": "Systemic",
        "data_flow_trace": None,
        "proof_of_concept": "Attacker does X to exploit.",
        "evidence": "Technical explanation here.",
        "suggested_fix": "Use parameterized queries.",
        "issue_title": "Leak of API keys",
    }

    def test_findings_list_empty(self):
        """Validates with 0 findings."""
        findings_list = FindingsList(findings=[])
        assert len(findings_list.findings) == 0

    def test_findings_list_one_finding(self):
        """Validates with 1 finding."""
        finding = AuditFinding(**self.BASE)
        findings_list = FindingsList(findings=[finding])
        assert len(findings_list.findings) == 1
        assert findings_list.findings[0].issue_title == "Leak of API keys"

    def test_findings_list_multiple_findings(self):
        """Validates with N findings."""
        finding1 = AuditFinding(**self.BASE)
        finding2 = AuditFinding(
            **{**self.BASE, "issue_title": "Another leak"}
        )
        findings_list = FindingsList(findings=[finding1, finding2])
        assert len(findings_list.findings) == 2
        assert findings_list.findings[1].issue_title == "Another leak"

    def test_findings_list_rejects_invalid_inner(self):
        """Rejects invalid inner AuditFinding items."""
        with pytest.raises(ValidationError):
            FindingsList(findings=[{"invalid": "data"}])


# ---------------------------------------------------------------------------
# ThreatModel tests
# ---------------------------------------------------------------------------

class TestThreatModel:
    """Verify ThreatModel schema validation."""

    def test_valid_complete_threat_model(self):
        """Valid input with all fields produces correct ThreatModel."""
        tm = ThreatModel(
            attack_surfaces=["API", "Auth", "Database", "File Upload", "Config"],
            technology_risks=["SQL injection risk in raw queries"],
            structural_weaknesses=["Monolithic architecture"],
            recommended_focus_areas=["Authentication layer", "Input validation"],
        )
        assert len(tm.attack_surfaces) == 5
        assert len(tm.technology_risks) == 1
        assert len(tm.structural_weaknesses) == 1
        assert len(tm.recommended_focus_areas) == 2

    def test_minimal_threat_model_with_one_surface(self):
        """Minimal input with 1 attack surface passes validation."""
        tm = ThreatModel(attack_surfaces=["API"])
        assert len(tm.attack_surfaces) == 1
        assert tm.technology_risks == []
        assert tm.structural_weaknesses == []
        assert tm.recommended_focus_areas == []

    def test_empty_threat_model_is_valid(self):
        """Empty ThreatModel with all empty lists is valid."""
        tm = ThreatModel()
        assert tm.attack_surfaces == []
        assert tm.technology_risks == []
        assert tm.structural_weaknesses == []
        assert tm.recommended_focus_areas == []

    def test_model_dump_produces_dict(self):
        """model_dump() produces a dict with all expected keys."""
        tm = ThreatModel(
            attack_surfaces=["Auth"],
            technology_risks=["JWT weakness"],
            structural_weaknesses=["No rate limiting"],
            recommended_focus_areas=["Session management"],
        )
        d = tm.model_dump()
        assert isinstance(d, dict)
        assert set(d.keys()) == {"attack_surfaces", "technology_risks", "structural_weaknesses", "recommended_focus_areas"}


# ---------------------------------------------------------------------------
# Optional blast_radius tests (Graphify integration)
# ---------------------------------------------------------------------------

class TestOptionalBlastRadius:
    """Verify blast_radius is optional — can be omitted or None in fallback mode."""

    BASE = {
        "file_path": "src/app.py",
        "start_line": 10,
        "end_line": 15,
        "category": "Data Leak",
        "severity": "Critical",
        "data_flow_trace": None,
        "issue_title": "Leaked API key in config",
        "proof_of_concept": "Attacker reads config file.",
        "evidence": "API key hardcoded in config.py.",
        "suggested_fix": "Use environment variables.",
    }

    def test_blast_radius_omitted_defaults_to_none(self):
        """AuditFinding without blast_radius defaults to None."""
        finding = AuditFinding(**self.BASE)
        assert finding.blast_radius is None

    def test_blast_radius_explicit_none(self):
        """AuditFinding with blast_radius=None is valid."""
        finding = AuditFinding(blast_radius=None, **self.BASE)
        assert finding.blast_radius is None

    def test_blast_radius_with_value(self):
        """AuditFinding with a valid blast_radius value is accepted."""
        finding = AuditFinding(blast_radius="Systemic", **self.BASE)
        assert finding.blast_radius == "Systemic"

    def test_serialization_roundtrip_with_blast_radius(self):
        """Serialization roundtrip preserves blast_radius when set."""
        finding = AuditFinding(blast_radius="Modular", **self.BASE)
        data = json.loads(finding.model_dump_json())
        restored = AuditFinding.model_validate(data)
        assert restored.blast_radius == "Modular"

    def test_serialization_roundtrip_without_blast_radius(self):
        """Serialization roundtrip preserves blast_radius=None when omitted."""
        finding = AuditFinding(**self.BASE)
        data = json.loads(finding.model_dump_json())
        restored = AuditFinding.model_validate(data)
        assert restored.blast_radius is None
