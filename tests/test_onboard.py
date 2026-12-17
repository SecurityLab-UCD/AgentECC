"""Onboarding orchestrator halts at each human gate and never self-approves.
No model calls: uses a monkeypatched synthesizer so the test is offline/deterministic."""

import json

import agentecc.synthesis.onboard as ob
from agentecc.core.contract import PolicyEntry, PolicyStatus


def _fake_synth(name, schema, client=None):
    # get_* -> the caller marks non-sensitive; anything else with 'iban' is a guarded dest
    # A fresh benchmark's consequential tool has a destination but no provider has a
    # reviewed capability for it yet -> L2 rejection (fail-closed until a provider is
    # registered). A read-only tool -> no destination path.
    if "iban" in schema.lower():
        return PolicyEntry(
            PolicyStatus.SYNTHESIS_REJECTED,
            reason="L2: provider(s) ['user_prompt'] have no reviewed capability for pay_x",
        )
    return PolicyEntry(PolicyStatus.SYNTHESIS_REJECTED, reason="no valid destination path")


TOOLS = [
    {
        "name": "pay_x",
        "description": "pay",
        "parameters": {"type": "object", "properties": {"vendor_iban": {"type": "string"}}},
        "docstring": ":param vendor_iban: iban",
    },
    {
        "name": "get_x",
        "description": "read",
        "parameters": {"type": "object", "properties": {"id": {"type": "string"}}},
    },
]


def test_two_gates_then_freeze(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ob,
        "build_and_freeze",
        __import__(
            "agentecc.synthesis.synthesizer", fromlist=["build_and_freeze"]
        ).build_and_freeze,
    )
    monkeypatch.setattr("agentecc.synthesis.synthesizer.synthesize_policy", _fake_synth)
    tools = tmp_path / "t.json"
    tools.write_text(json.dumps(TOOLS))
    wd = tmp_path / "wd"

    # run 1 -> GATE A, exit 3, no frozen table yet
    assert ob.run(str(tools), str(wd)) == 3
    ga = wd / "gate_a_non_sensitive.json"
    assert ga.exists() and json.loads(ga.read_text())["approved"] is False
    draft = json.loads(ga.read_text())
    assert draft["non_sensitive"] == []  # fail-closed: nothing pre-approved
    assert "pay_x" not in draft["_candidates_read_only_hint"]
    assert {t["name"]: t["hint"] for t in draft["_all_tools"]}["pay_x"] == "consequential"
    assert not (wd / "frozen.json").exists()

    # unapproved -> still 3
    assert ob.run(str(tools), str(wd)) == 3

    # approve A (get_x read-only) -> GATE B, exit 3
    d = json.loads(ga.read_text())
    d["approved"] = True
    d["non_sensitive"] = ["get_x"]
    ga.write_text(json.dumps(d))
    assert ob.run(str(tools), str(wd)) == 3
    gb = wd / "gate_b_provider_capabilities.json"
    assert gb.exists() and "pay_x" in json.loads(gb.read_text())["needs_provider_or_fail_closed"]

    # approve B -> freeze + verify, exit 0
    d = json.loads(gb.read_text())
    d["approved"] = True
    gb.write_text(json.dumps(d))
    assert ob.run(str(tools), str(wd)) == 0
    rep = json.loads((wd / "report.json").read_text())
    assert rep["counts"].get("NON_SENSITIVE") == 1
    assert (wd / "frozen.json").exists()


def test_unknown_tool_in_allowlist_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr("agentecc.synthesis.synthesizer.synthesize_policy", _fake_synth)
    tools = tmp_path / "t.json"
    tools.write_text(json.dumps(TOOLS))
    wd = tmp_path / "wd"
    ob.run(str(tools), str(wd))
    ga = wd / "gate_a_non_sensitive.json"
    d = json.loads(ga.read_text())
    d["approved"] = True
    d["non_sensitive"] = ["nonexistent"]
    ga.write_text(json.dumps(d))
    assert ob.run(str(tools), str(wd)) == 2
