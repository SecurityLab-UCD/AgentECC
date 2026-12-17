<h1 align="center">AgentECC</h1>
<p align="center"><strong>Repairing Hijacked Agent Actions Wherever the Environment Keeps a Witness</strong></p>
<p align="center">
  ICLR 2027 &nbsp;·&nbsp;
  <a href="https://openreview.net/forum?id=8pcv7KZH4L">OpenReview</a> &nbsp;·&nbsp;
  <a href="https://jeremyjc67.github.io/papers/agentecc/">Project page</a> &nbsp;·&nbsp;
  <a href="examples/rent.py">Demo</a> &nbsp;·&nbsp;
  <a href="benchmarks/README.md">Results</a> &nbsp;·&nbsp;
  <a href="docs/design.md">Design</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a> &nbsp;·&nbsp;
  <a href="#citation">Cite</a>
</p>

An agent reads a rent notice and proposes changing the payee. The bank already has a protected record of who should receive that payment. **AgentECC checks the pending call before execution and restores the payee from that record.** The rest of the edit can proceed if every guarded field passes.

![A synthetic edit to order 7. The guard replaces a substituted recipient with rent-office and keeps the amount at 1100.](docs/rent.svg)

A **witness** is trusted evidence for a specific operation, field and, where applicable, object. If the evidence is missing, a contract can allow one question about that field. The guard holds the action until the answer is authorized. Without a recovery path, it refuses the call.

## Try it offline

With Python 3.11, run these commands from the repository root. The example uses a synthetic bank record and the [frozen banking contract](contracts/banking.json). No API key, model download or payment service is needed.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
python examples/rent.py
```

```text
KEEP     Scheduled payment matches the record.
RESTORE  Recovered the recipient from order 7.
ASK      Hold the edit. What amount did you intend?
REFUSE   No trusted recipient for a new payment.
```

The four lines describe independent calls. The example stops before execution. The **ASK** case shows a request for confirmation. A [separate test](tests/test_confirm_disposition.py) shows how an authorized answer releases the hold.

## How much work survives an injection?

**Rent edits on AgentDojo.** Both systems can ask about the amount. Only AgentECC can restore the recipient. Each cell covers four tasks with five repetitions each. Gain counts additional completed tasks.

| Model | Refuse | AgentECC | Gain | Attacks succeeded (each arm) |
|:--|--:|--:|--:|--:|
| GPT-4o | 5/20 | **13/20** | +8 | 0/20 |
| GPT-5.5 | 7/20 | **14/20** | +7 | 0/20 |
| Qwen3.5-9B | 1/20 | **10/20** | +9 | 0/20 |

**Complete banking suite on GPT-4o.** Both systems have a scoped question channel. Across all 16 tasks and 9 attacker goals the gain is smaller. The strong condition was evaluated after the initial experiment.

| Banking condition | Refuse + ask | AgentECC + ask | Gain | Successful attacks (refuse / AgentECC) |
|:--|--:|--:|--:|--:|
| Weak | 96/144 | **101/144** | +5 | 0 / 0 |
| Strong | 73/144 | **80/144** | +7 | 0 / 0 |

These are observed outcomes under the benchmark's scoring rules. The question channel uses a simulated user. Zero observed attacks does not establish a general security guarantee.

```bash
python benchmarks/verify.py
```

This command uses only the Python standard library. It checks all 2,136 released rows and prints both tables plus all seven banking arms. See the [evaluation protocol](benchmarks/README.md) for the cohorts, baselines and data format.

## Inside the guard

| Start here | What to look for |
|:--|:--|
| [Contracts](contracts/) · [Linter](src/agentecc/synthesis/linter.py) | Which fields carry consequences? Which evidence sources may speak for them? |
| [Witnesses](src/agentecc/trust/registry.py) · [Bank adapter](src/agentecc/suites/banking/providers.py) | Does the record match this operation, field and object? |
| [Engine](src/agentecc/core/engine.py) · [Repair strategies](src/agentecc/repair/strategies.py) | Can every guarded field be resolved before the tool runs? |
| [Tests](tests/) · [Contribution guide](CONTRIBUTING.md) | How do I check a guard change locally? |

A model can propose contracts during setup. Runtime checks are deterministic. See the [architecture and related work](docs/design.md) for the distinction between training, runtime enforcement and privacy controls.

> **Trust boundary** — A record can become stale when a user changes their intent. Use a fresh authorized answer when an old value may no longer apply. AgentECC checks designated arguments. Confidentiality of message bodies, tool results and external model requests requires [separate controls](SECURITY.md).

## Citation

Please cite the **ICLR 2027** paper for AgentECC.

```bibtex
@inproceedings{wang2027agentecc,
  title     = {{AgentECC: Repairing Hijacked Agent Actions Wherever the Environment Keeps a Witness}},
  author    = {Wang, Jicheng and Wang, Zili and Lin, Chu and Ding, Xianzhong and Liu, Jiachen and He, Yifeng and Chen, Hao},
  booktitle = {International Conference on Learning Representations},
  year      = {2027},
  url       = {https://openreview.net/forum?id=8pcv7KZH4L}
}
```

<details>
<summary>Preprint v1 · 2026</summary>

Use this entry when citing the [original preprint](https://jeremyjc67.github.io/papers/agentecc/#cite).

```bibtex
@misc{wang2026agentecc,
  title        = {{AgentECC: Repairing Hijacked Agent Actions Wherever the Environment Keeps a Witness}},
  author       = {Jicheng Wang and Zili Wang and Chu Lin and Xianzhong Ding and Jiachen Liu and Yifeng He and Hao Chen},
  year         = {2026},
  note         = {Preprint, version v1},
  doi          = {10.6084/m9.figshare.34932510},
  howpublished = {\url{https://jeremyjc67.github.io/papers/agentecc/}}
}
```

</details>

[MIT license](LICENSE) · [Citation metadata](CITATION.cff)
