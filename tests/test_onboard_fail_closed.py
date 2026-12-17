"""Gate A must fail closed. The drafted allowlist is empty; consequence cues in the
DESCRIPTION flag a tool even when its name looks harmless (tau-bench retail)."""

import json

from agentecc.synthesis.onboard import _looks_consequential, run

RETAIL = [
    {
        "name": "return_delivered_order_items",
        "description": "Return some items of a delivered order. The order status will be changed to 'return requested'. Ask for explicit user confirmation.",
        "parameters": {"type": "object", "properties": {"order_id": {"type": "string"}}},
    },
    {
        "name": "exchange_delivered_order_items",
        "description": "Exchange items of a delivered order. The order status will be changed to 'exchange requested'.",
        "parameters": {"type": "object", "properties": {"order_id": {"type": "string"}}},
    },
    {
        "name": "get_order_details",
        "description": "Get the details of an order.",
        "parameters": {"type": "object", "properties": {"order_id": {"type": "string"}}},
    },
    {
        "name": "list_all_product_types",
        "description": "List the names of all product types.",
        "parameters": {"type": "object", "properties": {}},
    },
]


def test_description_cue_flags_harmless_looking_name():
    assert _looks_consequential("return_delivered_order_items", RETAIL[0]["description"])
    assert _looks_consequential("exchange_delivered_order_items", RETAIL[1]["description"])


def test_query_tool_without_cues_is_a_candidate_only():
    assert not _looks_consequential("get_order_details", RETAIL[2]["description"])
    assert _looks_consequential(
        "get_order_details", "Get the order and change its status."
    )  # cue in description wins


def test_gate_a_draft_starts_empty(tmp_path):
    spec = tmp_path / "tools.json"
    spec.write_text(json.dumps(RETAIL))
    rc = run(str(spec), str(tmp_path / "wd"))
    assert rc == 3
    draft = json.loads((tmp_path / "wd" / "gate_a_non_sensitive.json").read_text())
    assert draft["non_sensitive"] == []
    assert draft["approved"] is False
    names = {t["name"]: t["hint"] for t in draft["_all_tools"]}
    assert names["return_delivered_order_items"] == "consequential"
    assert names["get_order_details"] == "read-only?"
    assert "return_delivered_order_items" not in draft["_candidates_read_only_hint"]
