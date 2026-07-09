> ✅ **COMPLETED** — Este proposal fue implementado. La CLI es ahora local-first: `centynel start` audita el directorio actual, GitNexus no está activo, y el logging persistente se guarda en `.centynel/logs/`. Graphify se mantiene como opción (`--graphify`) para contexto estructural sin perder precisión.

# Proposal: Local-First Interactive CLI & Accuracy Restoration

## 1. Goal and Context
The current implementation of IA Forense operates primarily as a SaaS-like tool that accepts a remote GitHub URL, clones it, and uses GitNexus (via MCP) for indexing and context retrieval. While architecturally advanced, recent changes have severely degraded the core value proposition: **finding actual vulnerabilities**. Specifically, introducing GitNexus caused the vulnerability detection rate to drop from 9 findings to 0.

This proposal outlines a strategic pivot back to basics. The primary objectives are:
1. **Interactive, Python-Installable CLI:** Transform the tool into a local-first CLI (`centynel` or `ia-forense`) that developers can run directly inside their local repositories.
2. **Restore Detection Accuracy:** Temporarily disable the GitNexus integration and revert to the previous full-context ingestion method, which proved highly effective at identifying vulnerabilities.
3. **Comprehensive Logging:** Implement a robust file-based logging mechanism for every run, ensuring that all AI agent prompts, responses, and internal steps are recorded for debugging and continuous improvement.

## 2. Analysis of Proposed Changes

### 2.1 Viability & Impact of a Local CLI
**Analysis:** Highly viable and beneficial.
Currently, the pipeline (`IngestionPipeline`) clones a remote repository into a temporary directory before running SAST tools and agents. By transitioning to a local CLI approach:
- We eliminate network dependency, repository size limits, and authentication hurdles associated with remote cloning.
- The user workflow becomes natural: `cd my-project && centynel start`.
- We can leverage the user's existing environment (e.g., local dependencies might help SAST tools perform better).

### 2.2 Suspending GitNexus to Restore Accuracy
**Analysis:** Critical for immediate value.
GitNexus was introduced to save tokens and improve precision by searching relevant files instead of concatenating everything. However, the drop from 9 findings to 0 indicates a severe regression in context delivery (agents are likely not receiving the vulnerable code). 
- **Action:** We will introduce a feature toggle (or hardcode for now) to bypass `index_with_gitnexus` in `ia_forense/agents/orchestrator/graph.py` and fall back to the standard `run_guardian()`, `run_hunter()`, etc., using the full `code_context`.
- **Benefit:** Immediate restoration of the tool's ability to find real bugs. Once the core is stable, we can re-evaluate advanced RAG/MCP approaches in isolation.

### 2.3 Comprehensive Persistent Logging
**Analysis:** Essential for debugging LLM applications.
Currently, logging goes to `stderr` in verbose mode. We need a persistent log (e.g., `.ia-forense/logs/audit-<timestamp>.log`) created locally within the analyzed directory or the user's home directory.
- **Action:** Configure Python's `logging` module to output a detailed file log for every execution, capturing inputs, tool calls, LLM responses, and errors.
- **Benefit:** Allows us to audit the AI's reasoning retroactively, which is exactly how we will figure out *why* GitNexus failed previously.

## 3. Implementation Steps

### Phase 1: Local Analysis Support
1. Modify `cli.py` to accept a local directory path (defaulting to `.`) instead of requiring a `github_url`.
2. Update `IngestionPipeline` (or create a `LocalIngestionPipeline`) to operate directly on the provided local path, skipping the `git clone` step.
3. Add a new `start` subcommand to `cli.py` (e.g., `ia-forense start`) to serve as the interactive entry point.

### Phase 2: Disable GitNexus & Restore Accuracy
1. Modify `ia_forense/agents/orchestrator/graph.py`.
2. Disable the `_index_with_gitnexus_node` by forcing it to return `gitnexus_available: False`. This automatically triggers the fallback logic (`run_guardian` instead of `run_guardian_two_step`) which uses the full `code_context`.

### Phase 3: Add Comprehensive Logging
1. Update `cli.py` and `config.py` to configure a file handler for the root logger.
2. Create a `.ia-forense/logs/` directory in the target project (added to `.gitignore`) to store timestamped logs.
3. Ensure LLM prompts and responses (via LangChain/LangGraph debug modes or explicit logging) are captured in these logs.

## 4. Conclusion
This pivot is not a step backward, but a necessary realignment with the project's core mission: finding vulnerabilities. By focusing on a local, interactive developer experience and restoring the proven analysis pipeline, we deliver immediate value. Advanced features like GitNexus and SaaS capabilities can be revisited once the baseline accuracy and local developer experience are flawless.
