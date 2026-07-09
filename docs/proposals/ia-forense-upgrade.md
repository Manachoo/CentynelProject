> ✅ **COMPLETED (P1) / SUSTITUIDO (P2)** — El nodo de **threat modeling** fue implementado en `ia_forense/agents/orchestrator/threat_model.py` y está activo en el grafo. La idea de "Devil's Advocate" (P2) no se implementó como nodo separado; en su lugar, el bloque anti-alucinación compartido y los prompts de cada especialista cumplen la misma función.

# Proposal: ia-forense-upgrade

## Intent
Enhance the existing `ia_forense` LangGraph/StateGraph agent architecture by introducing threat modeling pre-analysis to improve the accuracy and depth of forensic audit findings, while avoiding LLM arrogance by injecting a doubt-driven approach directly into specialist agents.

## Scope

### In Scope
- **P1 - Threat Modeling**: Add a new "Threat Modeling" StateGraph node to run before specialized agents. This will provide necessary business and structural context to downstream specialists.
- **P2 - Doubt-Driven Specialists**: Inject "Devil's Advocate" doubt-driven verification into the system prompts of the specialized agents themselves, rather than as a post-processing step.

### Out of Scope
- Migrating away from LangGraph/StateGraph or Pydantic.
- Modifying agents outside the `ia_forense` scope.
- Building a new frontend or reporting UI.

## Capabilities

### New Capabilities
- `threat-modeling-pre-analysis`: Initial agent node that identifies attack vectors and structural risks before deep forensic analysis, guiding specialists with business context.

### Modified Capabilities
- `doubt-driven-specialists`: Updated specialist system prompts to actively doubt and rigorously verify their own findings before emitting them, reducing false positives without latency bottlenecks.

## Approach
The upgrade integrates directly into the existing Python LangGraph implementation:
1. **Threat Modeling (P1)**: Inject a new `ThreatModelingNode` at the start of the StateGraph. It will populate the shared state with identified attack surfaces, guiding downstream specialists.
2. **Doubt-Driven Specialists (P2)**: Enhance the system prompts of the existing specialized agents to act as their own "Devil's Advocate", challenging their own raw findings before forwarding them to the synthesizer.

## Affected Areas
| Area | Impact | Description |
|------|--------|-------------|
| `ia_forense/graph.py` | Modified | Add Threat Modeling node, wire into StateGraph |
| `ia_forense/nodes/threat_model.py` | New | Implementation of the Threat Modeling node |
| `ia_forense/nodes/specialists.py` | Modified | Inject doubt-driven verification into specialist system prompts |

## Risks
| Risk | Likelihood | Mitigation |
|------|------------|------------|
| Context inflation in specialists | Medium | Keep threat modeling output concise and focused |
| Increased LLM latency | Low | By moving verification to specialists, parallel execution avoids synthesizer bottlenecks |

## Rollback Plan
Revert the StateGraph definition in `ia_forense/graph.py` to the previous commit, remove the `ThreatModelingNode`, and restore the previous specialist system prompts.

## Dependencies
- Existing LangGraph and Pydantic libraries.

## Success Criteria
- [ ] StateGraph successfully executes the Threat Modeling node first.
- [ ] Specialist agents actively doubt their findings and discard weak ones before returning.
