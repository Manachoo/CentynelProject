"""Unit tests for the synthesizer report generator.

Tests deduplication logic, blast_radius sorting, and Markdown formatting.
"""

import pytest

from src.agents.synthesizer.report import (
    deduplicate,
    generate_report,
    sort_by_blast_radius,
)
from src.models.schema import AuditFinding, DataFlowTrace


@pytest.fixture
def sample_findings():
    """Create a list of sample findings for testing."""
    return [
        AuditFinding(
            vulnerability_type="SQL Injection",
            severity="Critical",
            data_flow_trace=[
                DataFlowTrace(
                    file_path="src/app.py",
                    line_number=42,
                    code_snippet="query = f'SELECT * FROM users WHERE id = {user_id}'",
                    description="Unsanitized input to SQL query"
                )
            ],
            logical_poc="SQL injection via user_id parameter",
            blast_radius=9,
            remediation="Use parameterized queries"
        ),
        AuditFinding(
            vulnerability_type="IDOR",
            severity="High",
            data_flow_trace=[
                DataFlowTrace(
                    file_path="src/api/users.py",
                    line_number=15,
                    code_snippet="user = User.objects.get(id=request.data['user_id'])",
                    description="Direct object reference without ownership check"
                )
            ],
            logical_poc="Access other users' data by changing user_id",
            blast_radius=8,
            remediation="Add ownership validation"
        ),
        AuditFinding(
            vulnerability_type="XSS",
            severity="Medium",
            data_flow_trace=[
                DataFlowTrace(
                    file_path="src/templates/profile.html",
                    line_number=23,
                    code_snippet="{{ user.bio }}",
                    description="Unescaped user input in template"
                )
            ],
            logical_poc="Inject script tag via bio field",
            blast_radius=6,
            remediation="Escape user input in templates"
        ),
    ]


@pytest.fixture
def duplicate_findings(sample_findings):
    """Create findings with duplicates for testing deduplication."""
    # Duplicate of the first finding with lower blast_radius
    duplicate = AuditFinding(
        vulnerability_type="SQL Injection",
        severity="Critical",
        data_flow_trace=[
            DataFlowTrace(
                file_path="src/app.py",
                line_number=42,
                code_snippet="query = f'SELECT * FROM users WHERE id = {user_id}'",
                description="Unsanitized input to SQL query"
            )
        ],
        logical_poc="SQL injection via user_id parameter",
        blast_radius=7,  # Lower blast_radius
        remediation="Use parameterized queries"
    )
    
    return sample_findings + [duplicate]


class TestDeduplication:
    """Tests for the deduplicate function."""
    
    def test_deduplicate_removes_duplicates(self, duplicate_findings):
        """Test that deduplicate removes duplicate findings."""
        result = deduplicate(duplicate_findings)
        
        # Should have 3 unique findings (not 4)
        assert len(result) == 3
    
    def test_deduplicate_keeps_higher_blast_radius(self, duplicate_findings):
        """Test that deduplicate keeps the finding with higher blast_radius."""
        result = deduplicate(duplicate_findings)
        
        # Find the SQL Injection finding
        sqli_finding = next(
            f for f in result if f.vulnerability_type == "SQL Injection"
        )
        
        # Should keep the one with blast_radius=9, not 7
        assert sqli_finding.blast_radius == 9
    
    def test_deduplicate_no_duplicates(self, sample_findings):
        """Test that deduplicate works when there are no duplicates."""
        result = deduplicate(sample_findings)
        assert len(result) == len(sample_findings)
    
    def test_deduplicate_empty_list(self):
        """Test that deduplicate handles empty list."""
        result = deduplicate([])
        assert result == []
    
    def test_deduplicate_different_files_not_duplicate(self):
        """Test that findings with different files are not considered duplicates."""
        findings = [
            AuditFinding(
                vulnerability_type="SQL Injection",
                severity="Critical",
                data_flow_trace=[
                    DataFlowTrace(
                        file_path="src/app.py",
                        line_number=42,
                        code_snippet="code1",
                        description="desc1"
                    )
                ],
                logical_poc="poc1",
                blast_radius=9,
                remediation="fix1"
            ),
            AuditFinding(
                vulnerability_type="SQL Injection",
                severity="Critical",
                data_flow_trace=[
                    DataFlowTrace(
                        file_path="src/other.py",  # Different file
                        line_number=42,
                        code_snippet="code2",
                        description="desc2"
                    )
                ],
                logical_poc="poc2",
                blast_radius=8,
                remediation="fix2"
            ),
        ]
        
        result = deduplicate(findings)
        assert len(result) == 2


class TestSortByBlastRadius:
    """Tests for the sort_by_blast_radius function."""
    
    def test_sort_descending_order(self, sample_findings):
        """Test that findings are sorted by blast_radius in descending order."""
        result = sort_by_blast_radius(sample_findings)
        
        blast_radii = [f.blast_radius for f in result]
        assert blast_radii == sorted(blast_radii, reverse=True)
    
    def test_sort_highest_first(self, sample_findings):
        """Test that the highest blast_radius finding comes first."""
        result = sort_by_blast_radius(sample_findings)
        
        assert result[0].blast_radius == 9
        assert result[0].vulnerability_type == "SQL Injection"
    
    def test_sort_empty_list(self):
        """Test that sort handles empty list."""
        result = sort_by_blast_radius([])
        assert result == []
    
    def test_sort_single_finding(self, sample_findings):
        """Test that sort handles single finding."""
        result = sort_by_blast_radius([sample_findings[0]])
        assert len(result) == 1


class TestGenerateReport:
    """Tests for the generate_report function."""
    
    def test_report_contains_header(self, sample_findings):
        """Test that report contains the header."""
        report = generate_report(sample_findings)
        assert "# Security Audit Report" in report
    
    def test_report_contains_findings_count(self, sample_findings):
        """Test that report contains the findings count."""
        report = generate_report(sample_findings)
        assert "**Total findings**: 3" in report
    
    def test_report_deduplicates_before_counting(self, duplicate_findings):
        """Test that report deduplicates before counting findings."""
        report = generate_report(duplicate_findings)
        # Should show 3 unique findings, not 4
        assert "**Total findings**: 3" in report
        assert "after deduplication from 4 raw" in report
    
    def test_report_sorted_by_blast_radius(self, sample_findings):
        """Test that report shows findings sorted by blast_radius."""
        report = generate_report(sample_findings)
        
        # SQL Injection (blast_radius=9) should appear before IDOR (8)
        sqli_pos = report.find("SQL Injection")
        idor_pos = report.find("IDOR")
        
        assert sqli_pos < idor_pos
    
    def test_report_contains_all_sections(self, sample_findings):
        """Test that report contains all required sections for each finding."""
        report = generate_report(sample_findings)
        
        # Check for required sections
        assert "**Data Flow Trace**:" in report
        assert "**Proof of Concept**:" in report
        assert "**Remediation**:" in report
        assert "**Blast Radius**:" in report
    
    def test_report_empty_findings(self):
        """Test that report handles empty findings list."""
        report = generate_report([])
        
        assert "# Security Audit Report" in report
        assert "No vulnerabilities found" in report
    
    def test_report_includes_code_snippets(self, sample_findings):
        """Test that report includes code snippets from data flow trace."""
        report = generate_report(sample_findings)
        
        # Check that code snippets are included
        assert "```" in report
        assert "SELECT * FROM users" in report
    
    def test_report_includes_file_paths(self, sample_findings):
        """Test that report includes file paths from data flow trace."""
        report = generate_report(sample_findings)
        
        # Check that file paths are included
        assert "src/app.py:42" in report
        assert "src/api/users.py:15" in report
    
    def test_report_severity_emojis(self, sample_findings):
        """Test that report includes severity emojis."""
        report = generate_report(sample_findings)
        
        # Check for severity indicators
        assert "Critical" in report
        assert "High" in report
        assert "Medium" in report
