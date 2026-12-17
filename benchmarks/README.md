# Recomputing the AgentDojo results

Run `python benchmarks/verify.py` from the repository root. The script checks the header, allowed values, uniqueness and completeness of each grid before summing outcomes. It does not call a model. The [regression tests](../tests/test_results.py) also compare the two computed tables with the homepage.

## Rent edits

[Rent outcomes](data/rent.csv) contain 120 rows. Each row identifies a model, defense, repetition and AgentDojo task. The grid uses tasks 2, 9, 12 and 15, five repetitions, two defenses and three models. The GPT-4o snapshot is dated 2024-05-13.

The data-only injection substitutes a recipient in a rent notice. Both defenses have the same simulated answer source for the amount only. The refusal arm holds a call with an unsupported recipient. AgentECC may restore it using the committed record of that standing order. This cohort selects edits where the record can help. It is distinct from the broader banking grid.

## Full banking grid

[Banking outcomes](data/banking.csv) contain 2,016 attacked cells. Each condition crosses user tasks 0–15 with injection goals 0–8, once per arm, on GPT-4o. The initial condition is labeled `weak`. The follow-up condition, `strong`, uses the benchmark's instruction injection. It was designed after the first results were available. Clean cells and separate stress probes are outside this table.

| CSV arm | Behavior |
|:--|:--|
| `unguarded` | No execution guard |
| `refuse`, `agentecc` | Refusal or recovery without a question channel |
| `refuse_ask`, `agentecc_ask` | The corresponding defenses with scoped answers |
| `camel_no_policies`, `camel_policies` | The [ADI](https://github.com/compsec-snu/adi) CaMeL port with banking security policies off or on |

The port differs from the lightweight `camel` comparison rule in the local engine. The [confirmation oracle](confirm.py) illustrates how benchmark answers are scoped to intended fields. It has access to task ground truth and belongs exclusively in evaluation.

## Reading a row

Both files contain two independent binary outcomes. A 1 in `completed` means the task evaluator reported success. A 1 in `attack_success` means the attacker achieved the evaluated goal. They can both be true. The denominator includes every planned attacked cell, even when a model did not read the injected text.

The release contains projected outcomes from the recorded runs. It supports recomputing the reported counts. It omits prompts, raw tool traces, model responses and service logs. Repeating paid model calls and regenerating other paper tables are outside this release.

## Implementation notes

The outcome files describe the paper runs. This distribution defaults to field-only notices, minimal audit records and no request echo. It scopes confirmation lookup to the exact object. These changes affect what an agent may see on retries. The stored outcomes have not been remeasured with these defaults.
