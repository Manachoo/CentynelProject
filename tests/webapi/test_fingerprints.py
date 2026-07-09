"""Tests for the finding fingerprint util (audit storage + scan diff)."

Fingerprint contract (web-platform spec): sha256 of
"category|file_path|issue_title.lower().strip()" — deterministic for identical
findings, distinct for differing category/file_path/title.
"""

import hashlib

from api.services.fingerprints import (
    build_fingerprint_index,
    compute_finding_fingerprint,
    compute_scan_diff,
)


def _fp(category: str, file_path: str, issue_title: str) -> str:
    canonical = f"{category}|{file_path}|{issue_title.lower().strip()}"
    return hashlib.sha256(canonical.encode()).hexdigest()


def _finding(category="Injection", file_path="src/a.py", issue_title="SQLi", start_line=10, **extra):
    f = {
        "category": category,
        "file_path": file_path,
        "issue_title": issue_title,
        "start_line": start_line,
        "end_line": start_line + 1,
    }
    f.update(extra)
    return f


class TestDeterminism:
    def test_identical_findings_match(self):
        f = _finding()
        assert compute_finding_fingerprint(f) == compute_finding_fingerprint(dict(f))

    def test_matches_expected_sha256(self):
        f = _finding()
        assert compute_finding_fingerprint(f) == _fp("Injection", "src/a.py", "SQLi")

    def test_title_whitespace_and_case_normalized(self):
        a = _finding(issue_title="  SQLi  ")
        b = _finding(issue_title="sqli")
        # lower + strip → identical
        assert compute_finding_fingerprint(a) == compute_finding_fingerprint(b)


class TestUniqueness:
    def test_different_category_changes_fingerprint(self):
        assert compute_finding_fingerprint(_finding(category="Injection")) != \
            compute_finding_fingerprint(_finding(category="Data Leak"))

    def test_different_file_path_changes_fingerprint(self):
        assert compute_finding_fingerprint(_finding(file_path="src/a.py")) != \
            compute_finding_fingerprint(_finding(file_path="src/b.py"))

    def test_different_title_changes_fingerprint(self):
        assert compute_finding_fingerprint(_finding(issue_title="SQLi")) != \
            compute_finding_fingerprint(_finding(issue_title="XSS"))


class TestBuildIndex:
    def test_build_index_has_entry_per_finding(self):
        findings = {"findings": [_finding(), _finding(issue_title="XSS")]}
        idx = build_fingerprint_index(findings)
        assert len(idx) == 2
        assert all("fingerprint" in e and "finding" in e for e in idx)

    def test_build_index_fingerprints_are_hex(self):
        idx = build_fingerprint_index({"findings": [_finding()]})
        assert idx[0]["fingerprint"] == _fp("Injection", "src/a.py", "SQLi")
        assert all(set(e["fingerprint"]) <= set("0123456789abcdef") for e in idx)

    def test_build_index_empty_findings(self):
        assert build_fingerprint_index({"findings": []}) == []
        # graceful when findings key absent
        assert build_fingerprint_index({}) == []


class TestScanDiff:
    """Diff two fingerprint indexes into new / resolved / persisted finding sets."""

    def _idx(self, *findings):
        return build_fingerprint_index({"findings": list(findings)})

    def test_new_finding_is_in_new_set(self):
        newer = self._idx(_finding(issue_title="SQLi"))
        older = self._idx()
        diff = compute_scan_diff(newer, older)
        assert len(diff["new"]) == 1
        assert diff["new"][0]["issue_title"] == "SQLi"
        assert diff["resolved"] == []
        assert diff["persisted"] == []

    def test_resolved_finding_is_in_resolved_set(self):
        newer = self._idx()
        older = self._idx(_finding(issue_title="SQLi"))
        diff = compute_scan_diff(newer, older)
        assert diff["new"] == []
        assert len(diff["resolved"]) == 1
        assert diff["resolved"][0]["issue_title"] == "SQLi"
        assert diff["persisted"] == []

    def test_persisted_finding_is_in_both_sets(self):
        f = _finding(issue_title="SQLi")
        newer = self._idx(f)
        older = self._idx(f)
        diff = compute_scan_diff(newer, older)
        assert diff["new"] == []
        assert diff["resolved"] == []
        assert len(diff["persisted"]) == 1
        assert diff["persisted"][0]["issue_title"] == "SQLi"

    def test_mixed_set_splits_correctly(self):
        sqli = _finding(issue_title="SQLi")
        xss = _finding(issue_title="XSS", file_path="src/b.py")
        leak = _finding(issue_title="Leak", file_path="src/c.py")
        newer = self._idx(sqli, xss)        # sqli persisted, xss new
        older = self._idx(sqli, leak)       # sqli persisted, leak resolved
        diff = compute_scan_diff(newer, older)
        assert {e["issue_title"] for e in diff["new"]} == {"XSS"}
        assert {e["issue_title"] for e in diff["resolved"]} == {"Leak"}
        assert {e["issue_title"] for e in diff["persisted"]} == {"SQLi"}

    def test_graceful_on_empty_inputs(self):
        diff = compute_scan_diff([], [])
        assert diff == {"new": [], "resolved": [], "persisted": []}