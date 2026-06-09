"""Unit tests for the synthesizer report generator.

Tests deduplication logic, blast_radius sorting, and Markdown formatting.
"""

import pytest

from ia_forense.agents.synthesizer.report import (
    deduplicate,
    generate_report,
    sort_by_blast_radius,
)
from ia_forense.models.schema import AuditFinding


@pytest.fixture
def sample_findings():
    """Create a list of sample findings for testing."""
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
            suggested_fix="Use parameterized queries"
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
            suggested_fix="Add ownership validation"
        ),
        AuditFinding(
            file_path="src/templates/profile.html",
            start_line=23,
            end_line=24,
            category="Injection",
            severity="Suggestion",
            blast_radius="Isolated",
            issue_title="XSS",
            data_flow_trace="1. user bio",
            proof_of_concept="Inject script tag via bio field",
            evidence="Unescaped user input in template",
            suggested_fix="Escape user input in templates"
        ),
    ]


@pytest.fixture
def duplicate_findings(sample_findings):
    """Create findings with duplicates for testing deduplication."""
    # Duplicate of the first finding with lower blast_radius
    duplicate = AuditFinding(
        file_path="src/app.py",
        start_line=42,
        end_line=43,
        category="Injection",
        severity="Critical",
        blast_radius="Modular",  # Lower blast_radius
        issue_title="SQL Injection",
        data_flow_trace="1. user input",
        proof_of_concept="SQL injection via user_id parameter",
        evidence="Unsanitized input to SQL query",
        suggested_fix="Use parameterized queries"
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
            f for f in result if f.issue_title == "SQL Injection"
        )
        
        # Should keep the one with blast_radius="Systemic", not "Modular"
        assert sqli_finding.blast_radius == "Systemic"
    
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
                file_path="src/app.py",
                start_line=42,
                end_line=43,
                category="Injection",
                severity="Critical",
                blast_radius="Systemic",
                issue_title="SQL Injection",
                data_flow_trace="1. user input",
                proof_of_concept="poc1",
                evidence="desc1",
                suggested_fix="fix1"
            ),
            AuditFinding(
                file_path="src/other.py",  # Different file
                start_line=42,
                end_line=43,
                category="Injection",
                severity="Critical",
                blast_radius="Modular",
                issue_title="SQL Injection",
                data_flow_trace="1. user input",
                proof_of_concept="poc2",
                evidence="desc2",
                suggested_fix="fix2"
            ),
        ]
        
        result = deduplicate(findings)
        assert len(result) == 2

    def test_deduplicate_overlapping_ranges(self):
        """Test that deduplicate handles overlapping line ranges."""
        findings = [
            AuditFinding(
                file_path="src/app.py",
                start_line=40,
                end_line=45,
                category="Injection",
                severity="Critical",
                blast_radius="Modular",
                issue_title="SQL Injection",
                data_flow_trace="1. user input",
                proof_of_concept="poc1",
                evidence="desc1",
                suggested_fix="fix1"
            ),
            AuditFinding(
                file_path="src/app.py",
                start_line=42,
                end_line=48,
                category="Injection",
                severity="Critical",
                blast_radius="Systemic",
                issue_title="SQL Injection",
                data_flow_trace="1. user input",
                proof_of_concept="poc2",
                evidence="desc2",
                suggested_fix="fix2"
            ),
        ]
        
        result = deduplicate(findings)
        assert len(result) == 1
        assert result[0].blast_radius == "Systemic"
        assert result[0].start_line == 42

    def test_deduplicate_scale_15_findings_with_duplicates(self, sample_findings):
        """Test deduplication scale with 15 findings containing 3 duplicates."""
        base_finding = sample_findings[0]
        findings = []
        # Create 12 unique findings
        for i in range(12):
            findings.append(AuditFinding(
                file_path=f"src/file_{i}.py",
                start_line=10,
                end_line=15,
                category="Injection",
                severity="Critical",
                blast_radius="Isolated",
                issue_title=f"Injection {i}",
                data_flow_trace="1. source",
                proof_of_concept="poc",
                evidence="evidence",
                suggested_fix="fix"
            ))
        
        # Add 3 duplicates (same file_path, start_line, category as the first 3)
        for i in range(3):
            findings.append(AuditFinding(
                file_path=f"src/file_{i}.py",
                start_line=10,
                end_line=15,
                category="Injection",
                severity="Critical",
                blast_radius="Systemic",  # higher blast radius
                issue_title=f"Duplicate {i}",
                data_flow_trace="1. source",
                proof_of_concept="poc",
                evidence="evidence",
                suggested_fix="fix"
            ))
            
        result = deduplicate(findings)
        
        # Total findings was 15, with 3 duplicates, should result in 12 unique
        assert len(result) == 12
        # The ones kept should have the higher blast radius
        for i in range(3):
            dup = next(f for f in result if f.file_path == f"src/file_{i}.py")
            assert dup.blast_radius == "Systemic"


class TestSortByBlastRadius:
    """Tests for the sort_by_blast_radius function."""
    
    def test_sort_descending_order(self, sample_findings):
        """Test that findings are sorted by blast_radius in descending order."""
        result = sort_by_blast_radius(sample_findings)
        
        blast_weights = {"Systemic": 3, "Modular": 2, "Isolated": 1}
        blast_radii = [blast_weights[f.blast_radius] for f in result]
        assert blast_radii == sorted(blast_radii, reverse=True)
    
    def test_sort_highest_first(self, sample_findings):
        """Test that the highest blast_radius finding comes first."""
        result = sort_by_blast_radius(sample_findings)
        
        assert result[0].blast_radius == "Systemic"
        assert result[0].issue_title == "SQL Injection"
    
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
        
        # Systemic (SQL Injection) should appear before Modular (IDOR)
        sqli_pos = report.find("SQL Injection")
        idor_pos = report.find("IDOR")
        
        assert sqli_pos < idor_pos
    
    def test_report_contains_all_sections(self, sample_findings):
        """Test that report contains all required sections for each finding."""
        report = generate_report(sample_findings)
        
        # Check for required sections
        assert "**Data Flow Trace**:" in report
        assert "**Proof of Concept**:" in report
        assert "**Suggested Fix**:" in report
        assert "**Blast Radius**:" in report
    
    def test_report_empty_findings(self):
        """Test that report handles empty findings list."""
        report = generate_report([])
        
        assert "# Security Audit Report" in report
        assert "No vulnerabilities found" in report
    
    def test_report_includes_code_snippets(self, sample_findings):
        """Test that report includes code snippets from suggested fix."""
        report = generate_report(sample_findings)
        
        # Check that code snippets are included
        assert "```python" in report
        assert "Use parameterized queries" in report
    
    def test_report_includes_file_paths(self, sample_findings):
        """Test that report includes file paths from location."""
        report = generate_report(sample_findings)
        
        # Check that file paths are included
        assert "`src/app.py`" in report
        assert "`src/api/users.py`" in report
    
    def test_report_severity_emojis(self, sample_findings):
        """Test that report includes severity indicators."""
        report = generate_report(sample_findings)
        
        # Check for severity indicators
        assert "Critical" in report
        assert "Warning" in report
        assert "Suggestion" in report
