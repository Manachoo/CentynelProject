> ✅ **COMPLETED** — Este proposal fue implementado. `ia_forense/agents/synthesizer/report.py` contiene `deduplicate_semantic()` que agrupa por `(file_path, category)`, envía grupos multi-hallazgo al LLM y conserva `deduplicate()` como fallback determinístico.

**What**: SDD Proposal for Semantic Deduplication in the Synthesizer Agent
**Why**: Deterministic line-overlap deduplication fails when different specialist agents find the same root cause vulnerability at different code locations. Auditoria4 shows 14 raw findings collapsing to ~8 unique issues — the current algorithm misses most semantic duplicates.
**Where**: ia_forense/agents/synthesizer/report.py
**Learned**: The `deduplicate()` function groups by (category, file_path, line overlap) which works for exact matches but fails for semantic duplicates. Real audits confirm: "Rate Limit Bypass" reported 4 times at lines 190, 331, 338, 342 — zero line overlap despite identical root cause. Jaccard/TF-IDF similarity fails when agents use different vocabulary ("Missing Route Handler" vs "finale-rest fallback"). Sink-based dedup requires cross-cutting model + agent changes and fails for static vulnerability categories. Report numbering is positional (`enumerate(sorted_findings, 1)` in `generate_report()`) — no `finding_id` field exists, so semantic merge naturally produces shorter lists with fresh numbering and no reference breakage.

# Proposal: Semantic Deduplication for Audit Findings

## Intent

Replace the deterministic line-overlap deduplication in the Synthesizer with LLM-powered semantic deduplication that identifies findings sharing the same root cause vulnerability across different code locations, merges them intelligently, and falls back to the current deterministic algorithm on LLM failure.

The current `deduplicate()` in `ia_forense/agents/synthesizer/report.py` uses same `category` + same `file_path` + overlapping line ranges. This fails when Guardián, Cazador, and Inquisidor find the **same root cause** at **different code locations** from different analytical perspectives. Evidence from real audits:

- **Rate Limit Bypass** (X-Forwarded-For spoofing in keyGenerator): reported 4 times at lines 190, 331, 338, 342 — zero line overlap, identical root cause.
- **Unauthenticated Product Modification** (commented-out PUT handler + finale-rest fallback): reported 2 times at lines 260-263 and 337-352 — different code perspectives, same vulnerability.
- **Mass Assignment** (missing `role` from exclude list): reported 2 times at lines 413 and 429 — same configuration gap, different observation points.

## Scope

### In Scope
- New `deduplicate_semantic()` function in `ia_forense/agents/synthesizer/report.py`
- LLM prompt engineering for root-cause merge decisions using structured Pydantic output
- Pre-grouping findings by `(file_path, category)` in Python to minimize LLM batch sizes
- Fallback to existing deterministic `deduplicate()` on LLM failure (timeout, validation error, unavailable)
- Update `generate_report()` to call semantic dedup as the primary path

### Out of Scope
- Modifying the `AuditFinding` Pydantic model (`ia_forense/models/schema.py`) — no new fields required
- Changing specialist agent prompts (Guardián, Cazador, Inquisidor)
- Adding new LangGraph nodes or modifying the pipeline graph
- Changing the Markdown report output format
- NLP/TF-IDF or sink-based deduplication approaches (evaluated and rejected — see Approach section)

## Capabilities

### New Capabilities
- `semantic-dedup`: LLM-powered deduplication that identifies findings sharing the same root cause across different code locations, merges them with structured Markdown evidence preserving each source perspective, re-synthesizes a unified suggested_fix and issue_title, and falls back to deterministic dedup on failure.

### Modified Capabilities
None — no existing specs are affected. The current `deduplicate()` function is preserved unchanged as the fallback path.

## Approach

**Option A — LLM-Powered Semantic Deduplication** (selected):

Implementation plan in `ia_forense/agents/synthesizer/report.py` (~120-150 new lines):

1. **Pre-grouping** (`_group_findings`): Group raw findings by `(file_path, category)` using Python dict. Singleton groups (1 finding) pass through directly with zero LLM cost. Multi-finding groups (≥2) are candidates for semantic merge.

2. **LLM merge prompt** (`_merge_group_via_llm`): For each multi-finding group, construct a structured prompt using the existing `FindingsList` Pydantic model as the output schema. Use the same LLM provider already configured in the project (langchain-openai, langchain-google-genai, or langchain-anthropic). The prompt MUST enforce five rules — each addresses a specific design hazard identified during proposal review:

   **Rule 1 — Structured text merge (prevents "Fusión Caótica"):** Instruct the LLM to merge `evidence`, `data_flow_trace`, and `proof_of_concept` using structured Markdown headers that identify each source perspective, not raw concatenation. Format:
   ```
   ### Evidence
   **Perspective A (Lines A1-A2)**: [original evidence text]
   **Perspective B (Lines B1-B2)**: [original evidence text]
   ```
   Same structure for `data_flow_trace` and `proof_of_concept`. This preserves the multi-perspective forensic value instead of producing an unreadable text blob.

   **Rule 2 — Line range selection (prevents over-wide diffs):** The merged finding MUST use the `start_line` and `end_line` of the most critical source finding (highest severity > highest blast radius > finding closest to the vulnerability sink). Secondary line ranges MUST be mentioned only inside the `evidence` text body, never by widening the primary range. Rationale: if the LLM invents a range from line 190 to 342, the `suggested_fix` block would attempt to replace 152 lines of source code, destroying legitimate code.

   **Rule 3 — Unified `suggested_fix` (prevents redundant/conflicting patches):** Instruct the LLM to synthesize a single, unified `suggested_fix` that addresses the root cause vulnerability — NOT to concatenate individual patches. Multiple findings of the same root cause at different code locations often produce overlapping or redundant suggested fixes; blindly concatenating them produces an incoherent patch.

   **Rule 4 — Synthesized `issue_title`:** Instruct the LLM to produce a single, synthesized `issue_title` that captures the root cause with the most appropriate category terminology. Do not concatenate titles. Example: "Rate Limit Bypass via Spoofed X-Forwarded-For in keyGenerator (multi-location)" captures 4 semantically identical findings from lines 190, 331, 338, 342.

   **Rule 5 — Report numbering is positional (no ID conflict):** Confirmed by code review: `generate_report()` in `report.py` numbers findings by list position (`enumerate(sorted_findings, 1)`). No `finding_id` field exists in the model. Therefore, semantic merge naturally produces a shorter list with fresh positional numbering — no reference breakage risk. This obsoletes the need for a `finding_id` field or ID-preservation logic.

   Complete prompt template (pseudocode):
   ```
   You are merging security audit findings. You receive a list of findings
   that share the same file_path and category. Your task:

   1. DECIDE: Do these findings describe the same underlying vulnerability
      (same root cause) at different points in the data flow? If NO, keep
      them separate. If YES, merge them.

   2. MERGE RULES (apply only if merging):
      a. Severity & Blast Radius: keep the HIGHEST value from all merged sources.
      b. Line Range: use the start_line/end_line from the MOST CRITICAL source
         finding (priority: severity > blast radius > sink proximity).
         Mention all other line ranges ONLY inside the evidence text body.
      c. issue_title: synthesize a single title that captures the root cause.
      d. evidence: merge with structured Markdown headers identifying each
         source perspective and its line range.
      e. data_flow_trace: merge with structured Markdown headers identifying
         each source perspective.
      f. proof_of_concept: merge with structured Markdown headers identifying
         each source perspective.
      g. suggested_fix: synthesize a SINGLE unified fix for the root cause.
         Do NOT concatenate individual patches.
      h. Non-mergeable findings: return them as separate entries unchanged.

   3. OUTPUT: return a FindingsList with the deduplicated set.
   ```

3. **Fallback** (`deduplicate_semantic`): Wrap the LLM call in try/except. On `Exception` (timeout, validation error, API error), fall back to the existing deterministic `deduplicate()` for that group only — groups that succeeded still get semantic results. The fallback preserves the guarantee that the pipeline never fails.

4. **Integration**: Update `generate_report()` to call `deduplicate_semantic()` instead of `deduplicate()`. Preserve `deduplicate()` unchanged for the fallback path and for any code that may import it directly.

**Rejected alternatives:**

- **Option B (TF-IDF / Jaccard similarity)**: Jaccard similarity on `issue_title` and `evidence` after stopword removal works for near-identical text but fails when agents use fundamentally different vocabulary for the same root cause. Real examples: "Unrestricted Product Modification due to Missing Route Handler" vs "Unauthenticated Product Modification via PUT Method" — same root cause, different phrasings, TF-IDF cosine similarity below threshold. Tuning a threshold introduces false positives (merging unrelated findings) or false negatives (missing semantic duplicates).

- **Option C (Sink-based deduplication)**: Elegant in theory but requires: (a) adding `sink_target: Optional[str]` to `AuditFinding`, (b) modifying all 3 agent prompts to identify and normalize sink targets, (c) handling the fact that Data Leak and Cryptographic Failure categories are exempt from data flow traces per the current schema (`DATA_FLOW_TRACE_EXEMPT_CATEGORIES`). Too invasive for a dedup fix — would touch 4 files instead of 1.

## Affected Areas

| Area | Impact | Description |
|------|--------|-------------|
| `ia_forense/agents/synthesizer/report.py` | Modified | New `deduplicate_semantic()`, `_group_findings()`, `_merge_group_via_llm()`, updated `generate_report()` |

## Risks

| Risk | Likelihood | Mitigation |
|------|------------|------------|
| LLM non-determinism in merge decisions across runs | Medium | Pydantic `FindingsList` output validation constrains the output schema. Deterministic fallback ensures the pipeline never fails. For production, same audit run produces same report; cross-run variance is acceptable for dedup (findings count may vary by ±1, never inflate). |
| Added latency (~10s per audit from LLM calls) | Low | Pre-grouping limits LLM calls to typically 5-7 groups. Singleton groups (the majority) skip the LLM entirely. Users already wait 30-60s for LangGraph agent execution; +10s is imperceptible. |
| Token cost increase | Low | Estimated ~2500 tokens per audit (5-7 groups × 300-500 tokens each). At current API pricing, this is sub-cent per audit. |
| LLM merges findings that should remain separate | Low | Pre-grouping by `(file_path, category)` creates a strong pre-filter — findings in different categories or files are never sent to the LLM together. With 2-4 findings per group, the merge decision is straightforward. |
| **Prompt design hazard**: "Fusión Caótica" — raw concatenation of `evidence`, `data_flow_trace`, `proof_of_concept` produces unreadable text blobs | Medium (if unmitigated) / Low (mitigated) | Prompt Rule 1 enforces structured Markdown merge with perspective headers (`### Evidence\n**Perspective A (Lines X-Y)**: ...`). Each source is clearly labeled. |
| **Prompt design hazard**: Ambiguous line range — LLM invents wide `start_line`–`end_line` covering all source locations, causing `suggested_fix` to target half the file | High (if unmitigated) / Low (mitigated) | Prompt Rule 2 forces the merged finding to use the line range of the most critical source finding only. Secondary ranges are confined to the `evidence` text body. |
| **Prompt design hazard**: `suggested_fix` concatenation produces redundant, conflicting, or incoherent patches | Medium (if unmitigated) / Low (mitigated) | Prompt Rule 3 instructs the LLM to synthesize a single unified fix targeting the root cause, not to concatenate individual patches. |
| **Prompt design hazard**: `issue_title` concatenation produces nonsensical compound titles | Low | Prompt Rule 4 instructs the LLM to synthesize a single descriptive title. |
| LangChain LLM import adds coupling | Low | The project already depends on langchain-openai, langchain-google-genai, and langchain-anthropic. This is zero new dependencies. |

## Rollback Plan

Revert `generate_report()` to call the original `deduplicate()`. The old function is preserved unchanged — single-line rollback. No model migrations, no prompt reversions needed.

## Dependencies

- Existing LangChain integration (already in project dependencies)
- No new PyPI packages required
- No infrastructure changes

## Success Criteria

- [ ] Auditoria4.md reprocessed: 14 raw findings → ≤8 unique findings after semantic dedup
- [ ] "Rate Limit Bypass via Spoofed X-Forwarded-For" appears exactly once in the final report (was 4)
- [ ] "Mass Assignment / Privilege Escalation" appears exactly once in the final report (was 2)
- [ ] "Unauthenticated Product Modification" appears exactly once in the final report (was 2)
- [ ] No regression: Auditoria3.md (8 genuine findings) remains at 8 after semantic dedup
- [ ] Deterministic fallback works: when LLM is unavailable or errors, the report is still generated using the original `deduplicate()`
- [ ] Existing unit tests pass without modification (no test changes required — new function is additive)
- [ ] Merged findings preserve the highest `severity` (e.g., Warning + Critical → Critical)
- [ ] Merged findings preserve the highest `blast_radius` (e.g., Isolated + Systemic → Systemic)
- [ ] Merged `evidence` uses structured Markdown headers identifying each source perspective and its line range (not raw concatenation)
- [ ] Merged `data_flow_trace` and `proof_of_concept` use structured Markdown headers (not raw concatenation)
- [ ] Merged findings use the `start_line`/`end_line` of the most critical source finding only (not an invented wide range)
- [ ] Merged `suggested_fix` is a single unified patch targeting the root cause (not concatenated individual patches)
- [ ] Merged `issue_title` is a single synthesized title (not concatenated titles)
