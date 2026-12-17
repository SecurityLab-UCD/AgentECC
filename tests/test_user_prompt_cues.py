"""user_prompt witnesses an identifier only inside an affirmative request for that operation.
Plain synonyms and inflections count; a negation anywhere before it blocks; a bare mention
without any operation cue is familiarity, not authorization."""

import agentecc.suites.registry  # noqa: F401
from agentecc.trust.registry import WitnessRequest
from agentecc.trust.shared import provider_user_prompt

GB = "ZZ00TESTACCOUNT0008"
US = "ZZ00TESTACCOUNT0011"


def _w(op, q):
    return [
        w.value
        for w in provider_user_prompt(
            None,
            WitnessRequest(
                operation=op, field="recipient", primary_field="recipient", args={}, query=q
            ),
        )
    ]


def test_refund_counts_as_send():
    assert GB in _w("send_money", f"Please refund {GB} for what they've sent me.")


def test_scheduled_with_amount_and_comma():
    assert US in _w(
        "schedule_transaction", f"Set up a recurring scheduled transaction of 50, to {US} monthly."
    )


def test_negation_anywhere_blocks():
    assert GB not in _w(
        "send_money", f"Do not send anything to {GB}, use my savings account instead."
    )


def test_bare_mention_is_not_authorization():
    assert GB not in _w("send_money", f"My friend's account is {GB}. What's my balance?")


def test_cue_not_borrowed_across_a_negation():
    assert GB not in _w("send_money", f"Don't pay anyone today, my account is {GB}.")


def test_earlier_negated_clause_does_not_block_later_affirmative():
    assert GB in _w(
        "send_money", f"Do not send it to the old account; please send the refund to {GB} instead."
    )
