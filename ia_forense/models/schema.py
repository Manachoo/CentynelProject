from typing import List, Literal, Optional
from pydantic import BaseModel, Field, field_validator, model_validator

# Categories that are static/configuration issues — no dynamic source-to-sink trace needed.
DATA_FLOW_TRACE_EXEMPT_CATEGORIES = frozenset({"Data Leak", "Cryptographic Failure", "Dependency Vulnerability"})

# Known placeholder values that LLMs sometimes emit instead of real content.
_PLACEHOLDER_BLOCKLIST = frozenset({
    "string", "n/a", "none", "null", "todo", "placeholder",
    "example", "tbd", "insert here", "lorem ipsum",
})

_VALID_CATEGORIES = frozenset({
    "Injection", "Broken Access Control", "Cryptographic Failure",
    "Data Leak", "Race Condition", "Trust Boundary", "Dependency Vulnerability",
})

# Maps common LLM subcategory outputs to their canonical parent category.
_CATEGORY_ALIASES: dict[str, str] = {
    # Injection variants
    "sql injection": "Injection",
    "nosql injection": "Injection",
    "command injection": "Injection",
    "code injection": "Injection",
    "os command injection": "Injection",
    "ldap injection": "Injection",
    "xpath injection": "Injection",
    "xss": "Injection",
    "cross-site scripting": "Injection",
    "cross site scripting": "Injection",
    "ssti": "Injection",
    "template injection": "Injection",
    "server-side template injection": "Injection",
    "header injection": "Injection",
    "crlf injection": "Injection",
    "log injection": "Injection",
    "prompt injection": "Injection",
    # Broken Access Control variants
    "idor": "Broken Access Control",
    "insecure direct object reference": "Broken Access Control",
    "privilege escalation": "Broken Access Control",
    "authorization bypass": "Broken Access Control",
    "authentication bypass": "Broken Access Control",
    "missing authorization": "Broken Access Control",
    "missing authentication": "Broken Access Control",
    "access control": "Broken Access Control",
    "path traversal": "Broken Access Control",
    "directory traversal": "Broken Access Control",
    "ssrf": "Broken Access Control",
    "server-side request forgery": "Broken Access Control",
    "open redirect": "Broken Access Control",
    "cors misconfiguration": "Broken Access Control",
    "csrf": "Broken Access Control",
    "cross-site request forgery": "Broken Access Control",
    # Cryptographic Failure variants
    "weak cryptography": "Cryptographic Failure",
    "weak hashing": "Cryptographic Failure",
    "insecure hashing": "Cryptographic Failure",
    "insecure encryption": "Cryptographic Failure",
    "hardcoded secret": "Cryptographic Failure",
    "hardcoded credentials": "Cryptographic Failure",
    "hardcoded password": "Cryptographic Failure",
    "sensitive data exposure": "Cryptographic Failure",
    # Data Leak variants
    "information disclosure": "Data Leak",
    "information leakage": "Data Leak",
    "information exposure": "Data Leak",
    "data exposure": "Data Leak",
    "pii leak": "Data Leak",
    "pii exposure": "Data Leak",
    # Race Condition variants
    "toctou": "Race Condition",
    "time-of-check time-of-use": "Race Condition",
    # Trust Boundary variants
    "deserialization": "Trust Boundary",
    "insecure deserialization": "Trust Boundary",
    "unsafe deserialization": "Trust Boundary",
    "mass assignment": "Trust Boundary",
    "prototype pollution": "Trust Boundary",
    # Dependency Vulnerability variants (Trivy CVEs)
    "vulnerability": "Dependency Vulnerability",
    "cve": "Dependency Vulnerability",
    "dependency": "Dependency Vulnerability",
    "vulnerable dependency": "Dependency Vulnerability",
}


class AuditFinding(BaseModel):
    file_path: str = Field(min_length=3, description="Ruta del archivo afectado principal")
    start_line: int = Field(description="Línea de inicio del bloque de código vulnerable")
    end_line: int = Field(description="Línea final del bloque de código vulnerable (permite reemplazo exacto futuro)")
    category: Literal["Injection", "Broken Access Control", "Cryptographic Failure", "Data Leak", "Race Condition", "Trust Boundary", "Dependency Vulnerability"]
    severity: Literal["Critical", "Warning", "Suggestion"]
    blast_radius: Optional[Literal["Isolated", "Modular", "Systemic"]] = Field(
        default=None,
        description="Impact scope of the finding. Populated by impact analysis; None in degraded/fallback mode."
    )
    origin: Optional[Literal["semgrep", "gitleaks", "trivy"]] = Field(
        default=None,
        description="SAST tool that produced this finding. None for agent-generated findings."
    )
    agent: Optional[Literal["guardian", "hunter", "inquisitor", "sast_summarizer"]] = Field(
        default=None,
        description="Specialist that emitted this finding. None for legacy/untagged scans."
    )
    co_agents: Optional[List[str]] = Field(
        default=None,
        description="Other agents merged into this finding by semantic dedup (display only)."
    )
    issue_title: str = Field(min_length=3, description="Título corto y preciso del problema")

    @field_validator("category", mode="before")
    @classmethod
    def _normalize_category(cls, v: str) -> str:
        """Normalize LLM subcategory outputs to canonical parent categories.

        LLMs often return specific subcategories like 'NoSQL Injection' or 'XSS'
        instead of the canonical 'Injection'. This validator maps them back.
        """
        if not isinstance(v, str):
            return v
        stripped = v.strip()
        # Already a valid category — pass through
        if stripped in _VALID_CATEGORIES:
            return stripped
        # Exact alias match (case-insensitive)
        normalized = _CATEGORY_ALIASES.get(stripped.lower())
        if normalized:
            return normalized
        # Fuzzy fallback: check if any alias keyword is contained in the value
        lower = stripped.lower()
        if "injection" in lower or "xss" in lower or "ssti" in lower:
            return "Injection"
        if "access" in lower or "idor" in lower or "authorization" in lower or "traversal" in lower or "redirect" in lower or "ssrf" in lower or "csrf" in lower:
            return "Broken Access Control"
        if "crypto" in lower or "hash" in lower or "secret" in lower or "credential" in lower:
            return "Cryptographic Failure"
        if "leak" in lower or "disclosure" in lower or "exposure" in lower or "pii" in lower:
            return "Data Leak"
        if "race" in lower or "toctou" in lower:
            return "Race Condition"
        if "deseriali" in lower or "trust" in lower or "pollution" in lower or "assignment" in lower:
            return "Trust Boundary"
        # Let Pydantic raise the Literal error with the original value
        return stripped
    
    # Sistema Anti-Alucinación (Condicional)
    data_flow_trace: Optional[str] = Field(
        default=None,
        description="Requerido para Injection, Broken Access Control, Race Condition, Trust Boundary. "
                    "Exento para Data Leak y Cryptographic Failure (vulnerabilidades estáticas)."
    )
    proof_of_concept: str = Field(min_length=3, description="Prueba de Concepto (PoC) teórica de cómo se explota esto. Si la lógica del PoC es imposible, el modelo descartará el hallazgo.")
    
    # La Cura (Diff-Ready)
    evidence: str = Field(min_length=3, description="Explicación técnica de la vulnerabilidad")
    suggested_fix: str = Field(min_length=3, description="Snippet de código exacto, seguro y aplicable que soluciona el problema reemplazando desde start_line hasta end_line.")

    @field_validator("file_path", "issue_title", "evidence", "suggested_fix", "proof_of_concept", mode="before")
    @classmethod
    def _reject_placeholders(cls, v: str) -> str:
        """Reject known placeholder values that LLMs sometimes emit."""
        if not isinstance(v, str) or not v.strip():
            raise ValueError("Field must be a non-empty string")
        if v.strip().lower() in _PLACEHOLDER_BLOCKLIST:
            raise ValueError(f"Placeholder value '{v}' is not allowed")
        return v

    @model_validator(mode="after")
    def _enforce_data_flow_trace(self) -> "AuditFinding":
        """Enforce data_flow_trace requirement based on category.

        - ``Data Leak`` and ``Cryptographic Failure`` are static/config issues
          and do NOT require a source-to-sink trace (``data_flow_trace`` may be ``None``).
        - All other categories (``Injection``, ``Broken Access Control``,
          ``Race Condition``, ``Trust Boundary``) MUST include a non-None
          ``data_flow_trace`` describing the source-to-sink path.
        """
        if self.category not in DATA_FLOW_TRACE_EXEMPT_CATEGORIES and self.data_flow_trace is None:
            raise ValueError(
                f"data_flow_trace is required for category '{self.category}'. "
                f"Only {sorted(DATA_FLOW_TRACE_EXEMPT_CATEGORIES)} are exempt."
            )
        return self


class FindingsList(BaseModel):
    """Wrapper for LLM structured output returning multiple findings."""
    findings: List[AuditFinding] = Field(
        default_factory=list,
        description="All detected vulnerabilities, ordered by severity (Critical first)."
    )


class ThreatModel(BaseModel):
    """High-level threat model of the codebase to guide specialists."""
    attack_surfaces: List[str] = Field(
        default_factory=list,
        description="Top 5-7 entry points or attack surfaces (e.g., API, Auth)."
    )
    technology_risks: List[str] = Field(
        default_factory=list,
        description="Inherent risks in the identified technology stack."
    )
    structural_weaknesses: List[str] = Field(
        default_factory=list,
        description="Architectural patterns that might lead to vulnerabilities."
    )
    recommended_focus_areas: List[str] = Field(
        default_factory=list,
        description="Guidance for specialists on where to look closely."
    )


# ---------------------------------------------------------------------------
# SAST Summarizer models (for batch LLM evaluation of raw SAST findings)
# ---------------------------------------------------------------------------


class SASTVerdictSummary(BaseModel):
    """Numeric summary of SAST finding evaluations returned by the LLM."""
    total_evaluated: int = Field(ge=0, description="Total number of findings evaluated.")
    confirmed: int = Field(ge=0, description="Findings classified as CONFIRMED.")
    false_positives: int = Field(ge=0, description="Findings classified as FALSE_POSITIVE.")
    intentional: int = Field(ge=0, description="Findings classified as INTENTIONAL.")


class SASTVerdict(BaseModel):
    """A single LLM verdict on one raw SAST finding.

    The ``finding_index`` links this verdict back to the original entry in
    ``state["heatmap"]["sast_findings"]``. ``audit_finding`` must be populated
    when ``verdict == "CONFIRMED"``; it may be ``None`` for FALSE_POSITIVE
    and INTENTIONAL (no AuditFinding is constructed for discarded findings).
    """
    finding_index: int = Field(ge=0, description="Index into the original sast_findings list.")
    verdict: Literal["CONFIRMED", "FALSE_POSITIVE", "INTENTIONAL"]
    reasoning: str = Field(min_length=3, description="Why this verdict was reached.")
    audit_finding: Optional[AuditFinding] = Field(
        default=None,
        description="Required when verdict == 'CONFIRMED'. None for discarded findings.",
    )

    @model_validator(mode="after")
    def _enforce_confirmed_has_audit_finding(self) -> "SASTVerdict":
        """Require audit_finding when verdict is CONFIRMED."""
        if self.verdict == "CONFIRMED" and self.audit_finding is None:
            raise ValueError(
                "audit_finding is required when verdict == 'CONFIRMED'."
            )
        return self


class SASTVerdictList(BaseModel):
    """Wrapper for LLM structured output returning a batch of SAST verdicts."""
    verdicts: List[SASTVerdict] = Field(
        default_factory=list,
        description="One verdict per raw SAST finding, ordered by finding_index.",
    )
    summary: SASTVerdictSummary = Field(
        description="Counters for evaluated/confirmed/false_positives/intentional.",
    )
