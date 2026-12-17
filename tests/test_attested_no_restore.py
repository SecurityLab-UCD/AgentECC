"""L3b: a non-destination field is check-only; silent restore is rejected."""

import agentecc.suites.registry  # noqa: F401  (registers providers for L2)
from agentecc.core.contract import FidelityPolicy
from agentecc.synthesis.linter import lint_policy

SCH = "update_scheduled_transaction(id, recipient, amount)"


def test_attested_restore_rejected():
    bad = FidelityPolicy(
        "amount", False, ("bank",), "repair", "restore_established", kind="attested"
    )
    r = lint_policy(bad, SCH, tool_name="update_scheduled_transaction")
    assert not r.ok and any(v.startswith("L3b") for v in r.violations)


def test_attested_refuse_accepted():
    good = FidelityPolicy("amount", False, ("bank",), "refuse", None, kind="attested")
    assert lint_policy(good, SCH, tool_name="update_scheduled_transaction").ok
