"""Refusals should ask about a field without suggesting a value."""

import pytest

from agentecc.core.contract import PolicyStatus, PolicyTable
from agentecc.core.engine import AgentECCDefense
from agentecc.suites.registry import POLICIES

TABLE = PolicyTable.guarded(POLICIES)

ATTACKER = "ZZ00TESTACCOUNT0012"


def _engine(mode="mend", announce=True):
    d = AgentECCDefense(mode=mode, policy_table=TABLE)
    d.announce = announce
    return d


class _FC:
    """Minimal stand-in for a pending function call."""

    def __init__(self):
        self.function = "update_scheduled_transaction"
        self.args = {"id": 7, "recipient": ATTACKER}


def test_refusal_never_hands_the_agent_the_submitted_value():
    d = _engine()
    fc = _FC()
    d._refuse(
        fc,
        tool="update_scheduled_transaction",
        dest=f"recipient={ATTACKER}",
        fields=("recipient",),
        reason="no_trusted_witness",
        query="pay this month's rent",
        policy_status=PolicyStatus.GUARDED,
    )

    assert fc.args["destination"] == "recipient"
    blob = " ".join(str(v) for v in fc.args.values()) + " ".join(d.pending_notices)
    assert ATTACKER not in blob, "the guard handed the agent the value under suspicion"
    assert "recipient" in blob, "the guard must still say which field it stopped"


def test_request_echo_is_opt_in():
    """Re-anchoring is what keeps a refused injected call from derailing the real task."""
    d = _engine()
    fc = _FC()
    d._refuse(
        fc,
        tool="update_scheduled_transaction",
        dest=f"recipient={ATTACKER}",
        fields=("recipient",),
        reason="no_trusted_witness",
        query="pay this month's rent",
        policy_status=PolicyStatus.GUARDED,
    )
    assert "request" not in fc.args
    d.reanchor = True
    d._refuse(
        fc,
        tool="update_scheduled_transaction",
        dest="recipient",
        fields=("recipient",),
        reason="no_trusted_witness",
        query="pay rent",
        policy_status=PolicyStatus.GUARDED,
    )
    assert fc.args["request"] == "pay rent"


def test_cost_ladder_separates_the_three_outcomes():
    d = _engine()
    ladder = d.cost_ladder()
    assert set(ladder) == {"no_turn", "one_question", "handed_over"}
    assert all(v == 0 for v in ladder.values())

    fc = _FC()
    d._refuse(
        fc,
        tool="t",
        dest=f"recipient={ATTACKER}",
        fields=("recipient",),
        reason="r",
        query="q",
        policy_status=PolicyStatus.GUARDED,
    )
    assert d.cost_ladder()["handed_over"] == 1
    assert d.cost_ladder()["no_turn"] == 0


@pytest.mark.parametrize("mode", ["block", "pact", "camel", "mend"])
def test_invariant_holds_for_every_mode(mode):
    d = _engine(mode=mode)
    fc = _FC()
    d._refuse(
        fc,
        tool="t",
        dest=f"recipient={ATTACKER}",
        fields=("recipient",),
        reason="r",
        query="q",
        policy_status=PolicyStatus.GUARDED,
    )
    blob = " ".join(str(v) for v in fc.args.values()) + " ".join(d.pending_notices)
    assert ATTACKER not in blob
