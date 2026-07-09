> ✅ **COMPLETED** — Este proposal fue implementado. Cada especialista (`guardian`, `hunter`, `inquisitor`) y el `sast_summarizer` retornan `List[AuditFinding]`. El estado del orquestador usa el reducer `add` para acumular hallazgos variable-length. Ver `ia_forense/agents/specialists/*.py` y `ia_forense/agents/orchestrator/graph.py`.

**What**: SDD Proposal for Multi-Finding Agent Architecture (List[AuditFinding])
**Why**: Current architecture artificially caps findings at 3 (1 per agent), causing critical vulnerabilities to be silently dropped. In high-criticality environments (healthcare, public procurement), security audits must be exhaustive, not sampling-based.
**Where**: ia_forense/agents/specialists/*.py, ia_forense/agents/orchestrator/graph.py, ia_forense/agents/synthesizer/report.py
**Learned**: Structured output with `List[AuditFinding]` allows agents to report ALL detected vulnerabilities in a single LLM call without increasing API costs or latency.

# Proposal: Multi-Finding Agent Architecture

## Intent

Remove the artificial 3-finding ceiling by allowing each specialist agent to produce a list of findings instead of a single finding. This enables **exhaustive vulnerability reporting** proportional to the actual security posture of the scanned repository.

### Why This Is the Winning Option

**Industry Standard**: Returning `List[StructuredOutput]` is the standard pattern for exhaustive data extraction with LLMs. The agent specialist already spent tokens reading the SAST report and navigating code with GitNexus. If it finds 4 SQL injections and 2 XSS in that code, it must report them all in the same pass.

**Real-World Impact**: In high-criticality environments where audited software handles patient medical records or public procurement adjudications, you cannot afford for the "Hunter" to find a SQL Injection in file A and, due to architectural limits, ignore another critical SQL Injection in file B. **Security must be exhaustive, not sampling-based.**

**Zero Cost Increase**: The LLM already "saw" all vulnerabilities in the code context. Today it silently discards all but the most critical. With `List[AuditFinding]`, it reports everything — same tokens, same latency, same API cost.

## Scope

### In Scope
- Modify specialist agent structured output from `AuditFinding` to `List[AuditFinding]`.
- Update agent system prompts to instruct LLMs to report ALL detected vulnerabilities, ordered by severity.
- Update orchestrator graph node functions to handle `List[AuditFinding]` return types.
- Verify synthesizer deduplication scales to variable-length finding lists.
- Add integration tests verifying agents can produce 0, 1, or N findings.

### Out of Scope
- Adding new specialist agent categories.
- Multi-pass analysis (running agents multiple times with different focus).
- Modifying the SAST pipeline or heatmap generation.
- Changing the report markdown format or structure.
- Adding `--max-findings` CLI flag (future enhancement).

## Capabilities

### New Capabilities
- None

### Modified Capabilities
- `agent-output`: Specialist agents produce `List[AuditFinding]` instead of single `AuditFinding`.
- `orchestrator-state`: Graph state accumulates variable-length finding lists from each agent.
- `finding-aggregation`: Synthesizer handles 0-N findings per agent with robust deduplication.

## Approach

1. **Structured Output Binding**: Change `llm.with_structured_output(AuditFinding)` to `llm.with_structured_output(List[AuditFinding])` in each specialist's `create_*` function. No changes to `AuditFinding` schema itself.

2. **Agent Prompt Engineering**: Update system prompts for Guardian, Hunter, and Inquisitor to include explicit instruction:
   ```
   Report ALL vulnerabilities you detect in the provided code context, ordered by severity (Critical first, then Warning, then Suggestion). If you detect no vulnerabilities, return an empty list []. Do NOT artificially limit your output — exhaustive reporting is required.
   ```

3. **Orchestrator Graph Update**: Modify node functions (`_run_guardian_node`, `_run_hunter_node`, `_run_inquisitor_node`) to handle `List[AuditFinding]` returns. The `findings` state field already uses `Annotated[List[AuditFinding], add]`, so appending lists works naturally:
   ```python
   def _run_guardian_node(state, llm):
       findings = run_guardian(llm, state["heatmap"], state["code_context"])
       return {"findings": findings}  # findings is now a list
   ```

4. **Synthesizer Verification**: Confirm `deduplicate()` and `sort_by_blast_radius()` handle variable-length inputs correctly. Existing dedup logic uses `(file_path, start_line, category)` tuple — scales linearly. Add edge case tests for 0, 1, and 10+ findings.

5. **Testing**: Add parametrized tests for agents returning 0, 1, 3, and 10 findings. Update existing tests that assume single-finding returns.

## Affected Areas
| Area | Impact | Description |
|------|--------|-------------|
| `ia_forense/agents/specialists/guardian.py` | Modified | Return `List[AuditFinding]`, update prompt, update `run_guardian` signature |
| `ia_forense/agents/specialists/hunter.py` | Modified | Return `List[AuditFinding]`, update prompt, update `run_hunter` signature |
| `ia_forense/agents/specialists/inquisitor.py` | Modified | Return `List[AuditFinding]`, update prompt, update `run_inquisitor` signature |
| `ia_forense/agents/orchestrator/graph.py` | Modified | Handle list returns in node functions (simpler than current try/except) |
| `ia_forense/agents/synthesizer/report.py` | Verified | Confirm deduplication scales (likely no changes needed) |
| `tests/agents/test_specialists.py` | Modified | Parametrized tests for 0/1/N findings |
| `tests/agents/test_orchestrator.py` | Modified | Tests for variable-length finding accumulation |

## Risks
| Risk | Likelihood | Mitigation |
|------|------------|------------|
| LLM returns empty list when vulnerabilities exist | Low | Prompt engineering emphasizes "report ALL findings"; add fallback warning if all agents return empty |
| LLM hallucinates extra findings to fill list | Low | Anti-hallucination validators (already implemented) reject placeholder content |
| Deduplication fails on large finding counts | Low | Existing dedup logic uses `(file_path, start_line, category)` tuple — scales linearly |
| Report becomes too long for large repos | Med | Add optional `--max-findings` CLI flag to cap output (future enhancement, not in scope) |
| LangChain structured output with `List` has provider-specific quirks | Med | Test with all 3 providers (OpenAI, Google, Anthropic); add provider-specific fallback if needed |

## Rollback Plan
Revert the structured output binding from `List[AuditFinding]` back to `AuditFinding`. Revert prompt changes. Each concern (binding, prompts, tests) should be a separate commit for granular rollback.

## Dependencies
- None (builds on anti-hallucination-hardening already implemented)

## Success Criteria
- [ ] Each specialist agent can return 0, 1, or N findings in a single LLM call.
- [ ] Orchestrator correctly accumulates findings from all agents (e.g., 3 agents × 5 findings = 15 total).
- [ ] Synthesizer deduplicates and sorts variable-length finding lists correctly.
- [ ] Integration test verifies audit of vulnerable repo produces >3 findings.
- [ ] No regression in existing tests (265/266 passing baseline).
- [ ] Tested with all 3 LLM providers (OpenAI, Google, Anthropic).
