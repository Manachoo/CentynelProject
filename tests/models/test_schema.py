import json

import pytest
from pydantic import ValidationError
from ia_forense.models.schema import (
    AuditFinding,
    FindingsList,
    SASTVerdict,
    SASTVerdictList,
    SASTVerdictSummary,
    ThreatModel,
    _PLACEHOLDER_BLOCKLIST,
)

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


# ---------------------------------------------------------------------------
# SAST origin field tests (Phase 1 — SAST Summarizer)
# ---------------------------------------------------------------------------

class TestSASTOriginField:
    """Verify the optional `origin` field on AuditFinding for SAST tool tracing."""

    BASE = {
        "file_path": "src/app.py",
        "start_line": 10,
        "end_line": 15,
        "category": "Data Leak",
        "severity": "Critical",
        "blast_radius": "Systemic",
        "data_flow_trace": None,
        "issue_title": "Leaked API key in config",
        "proof_of_concept": "Attacker reads config file.",
        "evidence": "API key hardcoded in config.py.",
        "suggested_fix": "Use environment variables.",
    }

    def test_origin_omitted_defaults_to_none(self):
        """AuditFinding without origin defaults to None (backward compat)."""
        finding = AuditFinding(**self.BASE)
        assert finding.origin is None

    def test_origin_semgrep_accepted(self):
        """AuditFinding with origin='semgrep' is accepted."""
        finding = AuditFinding(origin="semgrep", **self.BASE)
        assert finding.origin == "semgrep"

    def test_origin_gitleaks_accepted(self):
        """AuditFinding with origin='gitleaks' is accepted."""
        finding = AuditFinding(origin="gitleaks", **self.BASE)
        assert finding.origin == "gitleaks"

    def test_origin_trivy_accepted(self):
        """AuditFinding with origin='trivy' is accepted."""
        finding = AuditFinding(origin="trivy", **self.BASE)
        assert finding.origin == "trivy"

    def test_origin_explicit_none_is_valid(self):
        """AuditFinding with origin=None is valid."""
        finding = AuditFinding(origin=None, **self.BASE)
        assert finding.origin is None

    def test_origin_invalid_value_rejected(self):
        """AuditFinding with origin='invalid' is rejected by the Literal."""
        with pytest.raises(ValidationError):
            AuditFinding(origin="invalid", **self.BASE)

    def test_origin_roundtrip_none(self):
        """Serialization roundtrip preserves origin=None when omitted."""
        finding = AuditFinding(**self.BASE)
        data = json.loads(finding.model_dump_json())
        restored = AuditFinding.model_validate(data)
        assert restored.origin is None

    def test_origin_roundtrip_semgrep(self):
        """Serialization roundtrip preserves origin='semgrep'."""
        finding = AuditFinding(origin="semgrep", **self.BASE)
        data = json.loads(finding.model_dump_json())
        restored = AuditFinding.model_validate(data)
        assert restored.origin == "semgrep"


# ---------------------------------------------------------------------------
# Dependency Vulnerability category tests (Phase 1 — Trivy CVEs)
# ---------------------------------------------------------------------------

class TestDependencyVulnerabilityCategory:
    """Verify 'Dependency Vulnerability' is a valid category for Trivy CVEs."""

    BASE = {
        "file_path": "src/app.py",
        "start_line": 1,
        "end_line": 2,
        "severity": "Warning",
        "blast_radius": "Modular",
        "issue_title": "Vulnerable dependency requests==2.28.0",
        "data_flow_trace": None,
        "proof_of_concept": "Attacker exploits CVE in requests library.",
        "evidence": "requests 2.28.0 has known CVE-2023-XXXX.",
        "suggested_fix": "Upgrade requests to 2.31.0+.",
    }

    def test_dependency_vulnerability_category_valid(self):
        """'Dependency Vulnerability' is accepted as a category."""
        finding = AuditFinding(category="Dependency Vulnerability", **self.BASE)
        assert finding.category == "Dependency Vulnerability"

    def test_dependency_vulnerability_exempt_from_data_flow_trace(self):
        """Dependency Vulnerability does NOT require data_flow_trace."""
        finding = AuditFinding(category="Dependency Vulnerability", **self.BASE)
        assert finding.data_flow_trace is None

    def test_alias_vulnerability_maps_to_dependency_vulnerability(self):
        """Alias 'vulnerability' maps to 'Dependency Vulnerability'."""
        finding = AuditFinding(category="vulnerability", **self.BASE)
        assert finding.category == "Dependency Vulnerability"

    def test_alias_cve_maps_to_dependency_vulnerability(self):
        """Alias 'cve' maps to 'Dependency Vulnerability'."""
        finding = AuditFinding(category="cve", **self.BASE)
        assert finding.category == "Dependency Vulnerability"

    def test_alias_dependency_maps_to_dependency_vulnerability(self):
        """Alias 'dependency' maps to 'Dependency Vulnerability'."""
        finding = AuditFinding(category="dependency", **self.BASE)
        assert finding.category == "Dependency Vulnerability"


# ---------------------------------------------------------------------------
# SASTVerdict / SASTVerdictList / SASTVerdictSummary tests (Phase 1)
# ---------------------------------------------------------------------------

class TestSASTVerdict:
    """Verify SASTVerdict schema for LLM structured output of SAST evaluations."""

    BASE_FINDING = {
        "file_path": "src/app.py",
        "start_line": 42,
        "end_line": 43,
        "category": "Data Leak",
        "severity": "Critical",
        "blast_radius": "Systemic",
        "data_flow_trace": None,
        "issue_title": "Hardcoded API key",
        "proof_of_concept": "Attacker reads the key from source.",
        "evidence": "API key found in source code.",
        "suggested_fix": "Move to environment variable.",
    }

    def test_false_positive_without_audit_finding_ok(self):
        """FALSE_POSITIVE verdict without audit_finding is valid."""
        v = SASTVerdict(
            finding_index=0,
            verdict="FALSE_POSITIVE",
            reasoning="Pattern in test mock, not real code.",
        )
        assert v.verdict == "FALSE_POSITIVE"
        assert v.audit_finding is None

    def test_intentional_without_audit_finding_ok(self):
        """INTENTIONAL verdict without audit_finding is valid."""
        v = SASTVerdict(
            finding_index=0,
            verdict="INTENTIONAL",
            reasoning="CTF challenge code, deliberately vulnerable.",
        )
        assert v.verdict == "INTENTIONAL"
        assert v.audit_finding is None

    def test_confirmed_without_audit_finding_raises(self):
        """CONFIRMED verdict without audit_finding raises ValidationError."""
        with pytest.raises(ValidationError, match="audit_finding is required"):
            SASTVerdict(
                finding_index=0,
                verdict="CONFIRMED",
                reasoning="Real vulnerability detected.",
            )

    def test_confirmed_with_audit_finding_ok(self):
        """CONFIRMED verdict with a valid audit_finding is accepted."""
        finding = AuditFinding(**self.BASE_FINDING)
        v = SASTVerdict(
            finding_index=0,
            verdict="CONFIRMED",
            reasoning="Real vulnerability in production code.",
            audit_finding=finding,
        )
        assert v.verdict == "CONFIRMED"
        assert v.audit_finding is not None

    def test_confirmed_with_none_audit_finding_raises(self):
        """CONFIRMED verdict with explicit audit_finding=None raises."""
        with pytest.raises(ValidationError):
            SASTVerdict(
                finding_index=0,
                verdict="CONFIRMED",
                reasoning="Real vulnerability detected.",
                audit_finding=None,
            )

    def test_invalid_verdict_raises(self):
        """Invalid verdict value raises ValidationError."""
        with pytest.raises(ValidationError):
            SASTVerdict(
                finding_index=0,
                verdict="MAYBE",
                reasoning="Unsure about this finding.",
            )

    def test_negative_finding_index_raises(self):
        """finding_index < 0 raises ValidationError (ge=0)."""
        with pytest.raises(ValidationError):
            SASTVerdict(
                finding_index=-1,
                verdict="FALSE_POSITIVE",
                reasoning="Pattern in test mock.",
            )

    def test_short_reasoning_raises(self):
        """reasoning shorter than min_length=3 raises ValidationError."""
        with pytest.raises(ValidationError):
            SASTVerdict(
                finding_index=0,
                verdict="FALSE_POSITIVE",
                reasoning="no",
            )


class TestSASTVerdictSummary:
    """Verify SASTVerdictSummary counters."""

    def test_valid_summary(self):
        """A valid summary with all counters passes validation."""
        s = SASTVerdictSummary(
            total_evaluated=62,
            confirmed=29,
            false_positives=31,
            intentional=2,
        )
        assert s.total_evaluated == 62
        assert s.confirmed == 29
        assert s.false_positives == 31
        assert s.intentional == 2


class TestSASTVerdictList:
    """Verify SASTVerdictList wrapper for LLM structured output."""

    def test_empty_verdict_list_valid(self):
        """Validates with 0 verdicts."""
        summary = SASTVerdictSummary(
            total_evaluated=0, confirmed=0, false_positives=0, intentional=0,
        )
        lst = SASTVerdictList(verdicts=[], summary=summary)
        assert len(lst.verdicts) == 0

    def test_verdict_list_with_mixed_verdicts(self):
        """Validates with a mix of CONFIRMED, FALSE_POSITIVE, INTENTIONAL."""
        finding = AuditFinding(**TestSASTVerdict.BASE_FINDING)
        summary = SASTVerdictSummary(
            total_evaluated=3, confirmed=1, false_positives=1, intentional=1,
        )
        v1 = SASTVerdict(
            finding_index=0, verdict="CONFIRMED",
            reasoning="Real vuln in prod.", audit_finding=finding,
        )
        v2 = SASTVerdict(
            finding_index=1, verdict="FALSE_POSITIVE",
            reasoning="Pattern in test mock.",
        )
        v3 = SASTVerdict(
            finding_index=2, verdict="INTENTIONAL",
            reasoning="CTF challenge code.",
        )
        lst = SASTVerdictList(verdicts=[v1, v2, v3], summary=summary)
        assert len(lst.verdicts) == 3
        assert lst.summary.confirmed == 1

    def test_verdict_list_rejects_invalid_inner(self):
        """Rejects invalid inner SASTVerdict items."""
        summary = SASTVerdictSummary(
            total_evaluated=0, confirmed=0, false_positives=0, intentional=0,
        )
        with pytest.raises(ValidationError):
            SASTVerdictList(verdicts=[{"bad": "data"}], summary=summary)
