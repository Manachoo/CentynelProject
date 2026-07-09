> ✅ **COMPLETED** — Este proposal fue implementado. `AuditFinding` tiene validadores Pydantic que rechazan placeholders, exigen `data_flow_trace` para categorías dinámicas, normalizan categorías y el pipeline ya no cae al directorio raíz cuando SAST no encuentra nada. Los tres agentes comparten el `ANTI_HALLUCINATION_BLOCK` de `ia_forense/agents/prompts/anti_hallucination.py`.

**What**: SDD Proposal for Anti-Hallucination Hardening
**Why**: Fix Pydantic placeholder hallucination, SAST root-path fallback, and weak anti-hallucination enforcement across all specialist agents.
**Where**: ia_forense/models/schema.py, ia_forense/agents/specialists/guardian.py, ia_forense/agents/specialists/hunter.py, ia_forense/agents/specialists/inquisitor.py, ia_forense/pipeline/ingest.py
**Learned**: Empty SAST results defaulting to root `/` causes agents to hallucinate leaks. Prompt-only anti-hallucination rules are easily bypassed by LLMs — all three agents need consistent enforcement language.

# Proposal: Anti-Hallucination Hardening

## Intent
Address four hallucination vectors in the `ia-forense` agents:
1. Pydantic models accepting literal placeholders (e.g. "string").
2. Speculative "Data Leak" reports by the Guardian agent triggered by SAST fallbacks pointing to the root directory (`/`) without concrete file paths.
3. `file_path` accepting paths that don't exist in the scanned repository, allowing agents to fabricate files.
4. Inconsistent anti-hallucination enforcement across specialist agents — only Hunter has explicit "ANTI-HALLUCINATION RULE" language, while Guardian and Inquisitor rely on weaker prompt instructions that LLMs can bypass.

## Scope

### In Scope
- Add Pydantic field validators to `AuditFinding` (`ia_forense/models/schema.py`) to reject generic placeholder text and enforce minimum lengths.
- Modify SAST tool fallback logic (`ia_forense/pipeline/ingest.py`) so empty results don't default to the repo root `/`.
- Update Guardian agent prompt and logic (`ia_forense/agents/specialists/guardian.py`) to enforce that "Data Leaks" require literal code snippets in the `evidence` field, keeping `data_flow_trace` optional for static findings. Add Pydantic validation to reject directory paths (e.g. `/`) in the `file_path` field.
- Add `file_path` existence validation against the scanned repository tree, rejecting findings that reference files not present in the repo.
- Standardize anti-hallucination prompt language across all three specialist agents (Guardian, Hunter, Inquisitor) with consistent "ANTI-HALLUCINATION RULE" enforcement, requiring literal code snippets in `evidence` and rejecting speculative findings.

### Out of Scope
- Complete overhaul of the SAST pipeline beyond the root directory fallback logic.
- Adding programmatic code-snippet verification (checking that `evidence` text matches actual repo source) — deferred to a future change.
- Modifying the Synthesizer or Orchestrator agent prompts.

## Capabilities

### New Capabilities
- None

### Modified Capabilities
- `sast-analysis`: Modify SAST fallback logic and all specialist agent expectations.
- `finding-validation`: Enhance Pydantic validation on `AuditFinding` models, including file existence checks.
- `agent-prompt-consistency`: Standardize anti-hallucination rules across Guardian, Hunter, and Inquisitor prompts.

## Approach
1. **Validation**: Update `ia_forense/models/schema.py` to include `@field_validator` on `AuditFinding` string fields, rejecting values like "string" or "undefined" and enforcing `min_length`.
2. **Fallback Logic**: Modify `ia_forense/pipeline/ingest.py` (lines 181-184) to return an explicit empty state (`[]`) instead of falling back to `repo_path` or `src/` directory when SAST tools produce zero findings.
3. **Prompt Engineering (Guardian)**: Adjust `ia_forense/agents/specialists/guardian.py` to enforce that "Data Leaks" require the exact literal code snippet in the `evidence` field, keeping `data_flow_trace` optional for static secrets.
4. **Path Rejection**: Add a Pydantic validator on `file_path` to reject root (`/`) or generic directory paths, requiring a valid file extension.
5. **File Existence Check**: Add a `model_validator` on `AuditFinding` that validates `file_path` exists within the scanned repository tree. The repo path must be passed as validation context. Findings referencing non-existent files are rejected.
6. **Prompt Standardization**: Update all three specialist agent prompts (Guardian, Hunter, Inquisitor) to include a consistent "ANTI-HALLUCINATION RULE" block that: (a) requires literal code snippets quoted from the repo in the `evidence` field, (b) explicitly rejects speculative or unanchored findings, (c) mandates discarding findings that cannot be grounded in provided code context.

## Affected Areas
| Area | Impact | Description |
|------|--------|-------------|
| `ia_forense/models/schema.py` | Modified | Add Pydantic validators to `AuditFinding` (placeholder rejection, file existence, path validation) |
| `ia_forense/agents/specialists/guardian.py` | Modified | Tighten Guardian prompt to demand literal evidence for static secrets |
| `ia_forense/agents/specialists/hunter.py` | Modified | Align anti-hallucination prompt block with standardized format |
| `ia_forense/agents/specialists/inquisitor.py` | Modified | Strengthen anti-hallucination prompt to match Guardian/Hunter level |
| `ia_forense/pipeline/ingest.py` | Modified | Remove fallback to `/` for empty SAST results |

## Risks
| Risk | Likelihood | Mitigation |
|------|------------|------------|
| Overly strict validation drops valid findings | Med | Keep restricted word lists focused on literal schema defaults; use reasonable `min_length` |
| Guardian agent fails to report genuine leaks | Low | Ensure prompt still allows valid findings as long as file evidence is present |
| File existence check requires repo path in validation context | Med | Pass repo path via Pydantic validation context; findings generated outside a scan context (e.g. unit tests) can skip this check |
| Prompt changes alter agent behavior in unexpected ways | Low | Standardize wording only — do not change each agent's specialty focus area; verify with existing test suite |

## Rollback Plan
Revert the specific commits modifying the Pydantic schema validators, the specialist agent prompts, and the SAST fallback logic. Each concern (validation, prompts, fallback) should be a separate commit for granular rollback.

## Dependencies
- None

## Success Criteria
- [ ] `AuditFinding` throws validation errors when instantiated with literal "string" placeholders.
- [ ] Empty SAST scans do not return `/` as a finding path.
- [ ] Guardian agent requires literal code snippets in `evidence` for Data Leaks, without being forced to hallucinate a `data_flow_trace`.
- [ ] `AuditFinding` throws validation errors if `file_path` is set to `/` or a generic directory.
- [ ] `AuditFinding` throws validation errors if `file_path` does not exist in the scanned repository.
- [ ] All three specialist agents (Guardian, Hunter, Inquisitor) have consistent "ANTI-HALLUCINATION RULE" prompt blocks requiring literal code evidence.