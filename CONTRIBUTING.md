# Contributing

Use Python 3.11 and install the test dependencies from the project root.

```bash
python -m pip install -e ".[test]"
python examples/rent.py
python benchmarks/verify.py
python -m benchmarks.stress
python -m benchmarks.coverage
python -m pytest -q
```

For a guard change, include one legitimate action and one conflicting action in the tests. For a new provider, document who controls it, how it identifies the object, and when its evidence goes stale. A policy should fail closed when that source cannot establish a value.

Use synthetic fixtures and reserved example domains. Keep raw run directories, model messages, secrets and machine-specific settings out of the repository. See the [security notes](SECURITY.md) before sharing a reproducer.
