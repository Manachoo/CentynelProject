from typing import List
from pydantic import BaseModel, Field

class DataFlowTrace(BaseModel):
    file_path: str
    line_number: int
    code_snippet: str
    description: str

class AuditFinding(BaseModel):
    vulnerability_type: str = Field(description="Vulnerability category (e.g., SQLi, IDOR)")
    severity: str = Field(description="Severity: Critical, High, Medium, Low")
    data_flow_trace: List[DataFlowTrace] = Field(min_length=1, description="Step-by-step trace from source to sink")
    logical_poc: str = Field(description="Logical explanation or code proof of concept")
    blast_radius: int = Field(description="Score from 1-10 indicating systemic impact")
    remediation: str = Field(description="Guidance on fixing the vulnerability")
