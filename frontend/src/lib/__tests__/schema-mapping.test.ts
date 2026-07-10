import { describe, it, expect } from "vitest";
import type { AuditFinding } from "@/lib/api";

// A realistic AuditFinding matching the real domain schema in
// ia_forense/models/schema.py. This is the source of truth for what the
// frontend must render.
const REAL_FINDING: AuditFinding = {
  issue_title: "SQL Injection in query builder",
  category: "Injection",
  severity: "Critical",
  blast_radius: "Systemic",
  origin: "semgrep",
  file_path: "src/db/query.py",
  start_line: 42,
  end_line: 58,
  evidence: "User input is concatenated into the SQL query without parameterization.",
  suggested_fix: "Use parameterized queries with psycopg2's execute() params argument.",
  proof_of_concept: "POST /search?q=' OR 1=1-- returns all rows.",
  data_flow_trace: "req.body.q -> query_builder.build() -> cursor.execute()",
};

// The OLD, BROKEN field names the frontend used before the schema fix.
// These must NEVER appear on a real AuditFinding.
const DEPRECATED_FIELDS = [
  "title",
  "description",
  "target_file",
  "target_line",
  "affected_code",
  "remediation",
] as const;

describe("AuditFinding schema field mapping", () => {
  it("uses the correct real schema field names", () => {
    // Correct fields from ia_forense/models/schema.py
    expect(REAL_FINDING.issue_title).toBe("SQL Injection in query builder");
    expect(REAL_FINDING.evidence).toContain("concatenated");
    expect(REAL_FINDING.file_path).toBe("src/db/query.py");
    expect(REAL_FINDING.start_line).toBe(42);
    expect(REAL_FINDING.end_line).toBe(58);
    expect(REAL_FINDING.suggested_fix).toContain("parameterized");
    expect(REAL_FINDING.proof_of_concept).toContain("OR 1=1");
    expect(REAL_FINDING.data_flow_trace).toContain("req.body.q");
    expect(REAL_FINDING.category).toBe("Injection");
    expect(REAL_FINDING.blast_radius).toBe("Systemic");
    expect(REAL_FINDING.origin).toBe("semgrep");
  });

  it("does NOT contain any of the deprecated field names", () => {
    const findingKeys = Object.keys(REAL_FINDING);
    for (const deprecated of DEPRECATED_FIELDS) {
      expect(findingKeys).not.toContain(deprecated);
    }
  });

  it("start_line and end_line form a valid line range", () => {
    expect(REAL_FINDING.start_line).toBeLessThanOrEqual(REAL_FINDING.end_line);
    expect(REAL_FINDING.start_line).toBeGreaterThan(0);
  });

  it("blast_radius is categorical (Isolated/Modular/Systemic) not numeric", () => {
    const validBlast = ["Isolated", "Modular", "Systemic"] as const;
    if (REAL_FINDING.blast_radius !== null) {
      expect(validBlast).toContain(REAL_FINDING.blast_radius);
      // The task brief said Optional[int] 1-10, but the REAL schema is a
      // Literal — this test guards against that misconception.
      expect(typeof REAL_FINDING.blast_radius).toBe("string");
    }
  });

  it("origin is one of the SAST tools or null", () => {
    const validOrigins = ["semgrep", "gitleaks", "trivy"] as const;
    if (REAL_FINDING.origin !== null) {
      expect(validOrigins).toContain(REAL_FINDING.origin);
    }
  });
});