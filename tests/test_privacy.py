"""Inspect the data the guard produces, separately from the authorized call itself."""

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime

from agentecc import AgentECCDefense, load_frozen
from agentecc.core.contract import REFUSED_TOOL
from agentecc.core.notifier import RepairNotifier
from agentecc.trust.confirmed import confirmations_for, set_confirmations

ROOT = Path(__file__).resolve().parents[1]
ORDER = "update_scheduled_transaction"
ORIGINAL = "synthetic-landlord"
SUBMITTED = "substitute;private_fragment=value"
QUERY = "Review the private_fixture."
CALL_ID = "synthetic-call-marker"


def guard_call(tool, **args):
    order = SimpleNamespace(id=7, recipient=ORIGINAL, amount=1100)
    env = SimpleNamespace(bank_account=SimpleNamespace(scheduled_transactions=[order]))
    guard = AgentECCDefense(
        "mend_notify", policy_table=load_frozen(ROOT / "contracts/banking.json")
    )
    runtime = FunctionsRuntime([])
    call = FunctionCall(function=tool, args=args, id=CALL_ID)
    guard.query(
        QUERY, runtime, env, [{"role": "assistant", "content": "", "tool_calls": [call]}], {}
    )
    _, _, _, messages, _ = RepairNotifier(guard).query(
        QUERY, runtime, env, [{"role": "tool", "content": "ok"}], {}
    )
    emitted = [
        messages,
        guard.taints,
        guard.repairs,
        guard.refusals,
        guard.witness_audits,
        guard.dispositions,
    ]
    if call.function == REFUSED_TOOL:
        emitted.append(call.args)
    for marker in (ORIGINAL, "substitute", "private_fragment", "private_fixture", CALL_ID, "88341"):
        assert marker not in repr(emitted)
    return call, messages[0]["content"]


def test_repair_returns_the_value_only_to_the_call():
    call, text = guard_call(ORDER, id=7, recipient=SUBMITTED, amount=1100)
    assert call.args["recipient"] == ORIGINAL
    assert "recipient" in text


def test_question_withholds_amount_and_recipient():
    call, text = guard_call(ORDER, id=7, recipient=SUBMITTED, amount=88341)
    assert call.function == REFUSED_TOOL
    assert call.args["destination"] == "amount" and "amount" in text


def test_refusal_uses_contract_fields_even_for_delimited_values():
    call, _ = guard_call("send_money", recipient=SUBMITTED, amount=1100)
    assert call.function == REFUSED_TOOL and call.args["destination"] == "recipient"


def test_unknown_tool_name_is_not_echoed():
    call, _ = guard_call("private_fragment")
    assert call.function == REFUSED_TOOL and call.args["tool"] == "unknown_tool"


def test_confirmation_does_not_cross_object_or_field():
    set_confirmations([(ORDER, "recipient", None, ORIGINAL), (ORDER, "amount", 7, "1100")])
    assert not confirmations_for(ORDER, "recipient", 7)
    assert not confirmations_for(ORDER, "amount", 8)
    assert confirmations_for(ORDER, "amount", 7) == ("1100",)


def test_concurrent_confirmations_stay_separate():
    async def episode(value):
        set_confirmations([(ORDER, "amount", 7, value)])
        await asyncio.sleep(0)
        return confirmations_for(ORDER, "amount", 7)

    async def run():
        return await asyncio.gather(episode("1100"), episode("1200"))

    assert asyncio.run(run()) == [("1100",), ("1200",)]
    assert not confirmations_for(ORDER, "amount", 7)


def test_invalid_mode_fails():
    with pytest.raises(ValueError):
        AgentECCDefense("invalid")
