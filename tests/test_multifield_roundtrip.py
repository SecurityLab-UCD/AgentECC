"""field_bindings survive freeze -> JSON -> load, so an agent-generated multi-segment
table reaches the runtime engine intact."""

import json

from agentecc.core.contract import FidelityPolicy, FieldBinding, PolicyEntry, PolicyStatus
from agentecc.synthesis.synthesizer import _entry_to_dict, _policy_from_dict


def test_field_bindings_round_trip():
    pol = FidelityPolicy(
        "recipient",
        False,
        ("bank",),
        "repair",
        "restore_established",
        field_bindings=(
            FieldBinding(
                "recipient", False, ("bank", "user_prompt"), "repair", "restore_established"
            ),
            FieldBinding("amount", False, ("bank",), "repair", "restore_established"),
        ),
    )
    # real path: serialise -> JSON string -> load (as freeze/load_frozen does)
    d = json.loads(json.dumps(_entry_to_dict(PolicyEntry(PolicyStatus.GUARDED, policy=pol))))
    assert isinstance(d["policy"]["field_bindings"], list)
    assert d["policy"]["field_bindings"][1]["field"] == "amount"
    back = _policy_from_dict(d["policy"])
    assert len(back.field_bindings) == 2
    assert back.field_bindings[1].field == "amount"
    assert back.field_bindings[1].trusted_providers == ("bank",)
    assert isinstance(back.field_bindings[0], FieldBinding)
