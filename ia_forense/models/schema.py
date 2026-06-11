from typing import List, Literal, Optional
from pydantic import BaseModel, Field, field_validator, model_validator

# Categories that are static/configuration issues — no dynamic source-to-sink trace needed.
DATA_FLOW_TRACE_EXEMPT_CATEGORIES = frozenset({"Data Leak", "Cryptographic Failure"})

# Known placeholder values that LLMs sometimes emit instead of real content.
_PLACEHOLDER_BLOCKLIST = frozenset({
    "string", "n/a", "none", "null", "todo", "placeholder",
    "example", "tbd", "insert here", "lorem ipsum",
})


class AuditFinding(BaseModel):
    file_path: str = Field(min_length=3, description="Ruta del archivo afectado principal")
    start_line: int = Field(description="Línea de inicio del bloque de código vulnerable")
    end_line: int = Field(description="Línea final del bloque de código vulnerable (permite reemplazo exacto futuro)")
    category: Literal["Injection", "Broken Access Control", "Cryptographic Failure", "Data Leak", "Race Condition", "Trust Boundary"]
    severity: Literal["Critical", "Warning", "Suggestion"]
    blast_radius: Optional[Literal["Isolated", "Modular", "Systemic"]] = Field(
        default=None,
        description="Impact scope of the finding. Populated by GitNexus impact analysis; None in degraded/fallback mode."
    )
    issue_title: str = Field(min_length=3, description="Título corto y preciso del problema")
    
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
