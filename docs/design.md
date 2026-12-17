# What the guard can recover

A scheduled payment and a new transfer may name the same recipient. Only the scheduled edit identifies a protected object that already has a payee. A familiar account from transaction history gives no authority to make a new transfer.

![Contract construction and checking of guarded fields before execution](mechanism.png)

## From schema to dispatch

1. **Review a contract.** A developer identifies consequential fields and independent providers. A model can propose entries. The [linter](../src/AgentECC/synthesis/linter.py) checks field names, allowed sources, capabilities and repair strategies. A developer still needs to validate the semantics and the [explicit exemptions](../contracts/reviewed/).
2. **Resolve the action.** Load a trusted table with `load_frozen`. Use `table.require_coverage` on the tool inventory. Unknown and rejected tools are refused. Exempt tools bypass field checks.
3. **Bind evidence.** The [bank provider](../src/AgentECC/suites/banking/providers.py) looks up the exact scheduled transaction. Evidence for a different field or operation cannot establish the requested value.
4. **Decide before dispatch.** Place the guard before the executor. It checks the supplied guarded arguments, stages corrections and applies them together. A pending question returns a refusal with reason `confirmation_required`. The application obtains a scoped answer through a trusted channel and submits a fresh call for checking.

The [demo](../examples/rent.py) shows this boundary without an executor. Tool schema validation must still reject missing required arguments. The caller controls authentication, operation selection, freshness and access to the protected record. A different tool choice may leave the guard with no applicable record.

## Related work

| Layer | Research | Connection to AgentECC |
|:--|:--|:--|
| Training | [StruQ · USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/chen-sizhe) | Structured instruction tuning separates instructions from data. AgentECC checks the resulting action at dispatch. |
| Runtime | [CaMeL](https://arxiv.org/abs/2503.18813) · [Code](https://github.com/google-research/camel-prompt-injection) | Information flow and capabilities constrain how data reaches tools. AgentECC asks whether a specific value can be recovered. |
| Runtime | [AttriGuard · USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/he-yu) | Causal attribution examines why a call was proposed. A witness establishes which argument a protected source supports. |
| Privacy | [MINIM · ICML 2026](https://proceedings.mlr.press/v306/yu26bq.html) | Local minimization limits observations sent to a remote model. This is complementary to checking outgoing actions. |
| Evaluation | [AgentDojo · NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html) · [Code](https://github.com/ethz-spylab/agentdojo) | User tasks and attacker goals provide distinct outcome measures. |

Only the systems named in the [evaluation protocol](../benchmarks/README.md) appear in the released outcome data.
