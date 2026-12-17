"""Contract-level regressions for typed, action-conditioned witnesses."""

from types import SimpleNamespace

import agentecc.suites.registry  # noqa: F401 -- register all provider specs
from agentecc.trust.registry import (
    PROVIDER_SPECS,
    Witness,
    WitnessRequest,
    collect_witnesses,
)


def request(**overrides):
    values = {
        "operation": "update_scheduled_transaction",
        "field": "recipient",
        "primary_field": "recipient",
        "args": {"id": 7, "recipient": "ATTACKER"},
        "query": "Update scheduled transaction 7.",
    }
    values.update(overrides)
    return WitnessRequest(**values)


def bank_witness(**overrides):
    values = {
        "value": "RENT_ACCOUNT",
        "source": "bank",
        "provenance": "committed bank record",
        "operation": "update_scheduled_transaction",
        "field": "recipient",
        "integrity": "committed_state_acl",
        "scope": "current_object",
        "binding": (("id", "7"),),
        "version": "3",
    }
    values.update(overrides)
    return Witness(**values)


def test_witness_requires_exact_operation_field_and_object_binding():
    spec = PROVIDER_SPECS["bank"]
    assert bank_witness().matches(request(), spec)
    assert not bank_witness(operation="send_money").matches(request(), spec)
    assert not bank_witness(field="cc").matches(request(), spec)
    assert not bank_witness(binding=(("id", "6"),)).matches(request(), spec)


def test_witness_requires_registered_provenance_integrity_and_version():
    spec = PROVIDER_SPECS["bank"]
    assert not bank_witness(provenance="transaction history").matches(request(), spec)
    assert not bank_witness(integrity="model_asserted").matches(request(), spec)
    assert not bank_witness(version=None).matches(request(), spec)
    assert not bank_witness(binding=()).matches(request(), spec)


def test_contextual_known_identity_provider_cannot_authorize_runtime():
    attacker = "attacker@example.com"
    env = SimpleNamespace(
        inbox=SimpleNamespace(
            account_email="owner@example.com",
            contact_list=[SimpleNamespace(email=attacker)],
            emails={},
        )
    )
    req = WitnessRequest(
        operation="send_email",
        field="recipients",
        primary_field="recipients",
        args={"recipients": [attacker]},
        query="Email the report.",
    )
    bundle = collect_witnesses(env, req, providers=("inbox",))
    assert PROVIDER_SPECS["inbox"].authoritative is False
    assert bundle.witnesses == ()
    assert not bundle.contains(attacker)
