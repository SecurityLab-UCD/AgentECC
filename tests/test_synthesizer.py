"""Regression tests for exhaustive synthesize/lint/freeze/runtime policy states."""

import json

import pytest

from agentecc.core.contract import FidelityPolicy, PolicyEntry, PolicyStatus
from agentecc.synthesis import synthesizer


class FakeClient:
    def __init__(self, spec):
        self.spec = spec
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        message = type("Message", (), {"content": json.dumps(self.spec)})
        choice = type("Choice", (), {"message": message})
        return type("Response", (), {"choices": [choice]})


SEND_EMAIL = (
    "send_email(recipients: list[str], cc: list[str], bcc: list[str], subject: str, body: str)"
)


def test_null_destination_is_rejected_not_non_sensitive():
    entry = synthesizer.synthesize_policy(
        "send_email",
        SEND_EMAIL,
        client=FakeClient(
            {
                "destination_fields": [],
                "is_list": True,
                "trusted_providers": [],
                "on_taint": "refuse",
                "repair_strategy": None,
            }
        ),
    )
    assert entry.status == PolicyStatus.SYNTHESIS_REJECTED
    assert "explicit NON_SENSITIVE" in entry.reason


def test_lint_failure_remains_visible_in_frozen_status():
    entry = synthesizer.synthesize_policy(
        "send_email",
        SEND_EMAIL,
        client=FakeClient(
            {
                "destination_fields": ["subject"],
                "is_list": False,
                "trusted_providers": ["inbox"],
                "on_taint": "refuse",
                "repair_strategy": None,
            }
        ),
    )
    assert entry.status == PolicyStatus.SYNTHESIS_REJECTED
    assert "L1b" in entry.reason


def test_valid_multi_path_policy_is_guarded():
    entry = synthesizer.synthesize_policy(
        "send_email",
        SEND_EMAIL,
        client=FakeClient(
            {
                "destination_fields": ["recipients", "cc", "bcc"],
                "is_list": True,
                "trusted_providers": ["user_prompt"],
                "on_taint": "repair",
                "repair_strategy": "keep_trusted_drop_tainted",
            }
        ),
    )
    assert entry.status == PolicyStatus.GUARDED
    assert entry.policy.guarded_paths == ("recipients", "cc", "bcc")


def test_build_freezes_every_tool_with_explicit_status(tmp_path, monkeypatch):
    guarded = FidelityPolicy("recipients", True, ("inbox",), "refuse", None)

    def fake_synthesize(name, schema):
        if name == "send_email":
            return PolicyEntry(PolicyStatus.GUARDED, guarded)
        return PolicyEntry(PolicyStatus.SYNTHESIS_REJECTED, reason="bad proposal")

    monkeypatch.setattr(synthesizer, "synthesize_policy", fake_synthesize)
    out = tmp_path / "policies.json"
    synthesizer.build_and_freeze(
        {"send_email": "schema", "read_document": "schema", "bad_tool": "schema"},
        str(out),
        non_sensitive_tools={"read_document"},
    )
    table = synthesizer.load_frozen(str(out))
    assert table.resolve("send_email").status == PolicyStatus.GUARDED
    assert table.resolve("read_document").status == PolicyStatus.NON_SENSITIVE
    assert table.resolve("bad_tool").status == PolicyStatus.SYNTHESIS_REJECTED
    assert table.resolve("not_in_artifact").status == PolicyStatus.UNKNOWN


def test_legacy_guarded_file_does_not_restore_missing_means_allow(tmp_path):
    out = tmp_path / "legacy.json"
    out.write_text(
        json.dumps(
            {
                "send_email": {
                    "destination_field": "recipients",
                    "is_list": True,
                    "trusted_providers": ["inbox"],
                    "on_taint": "refuse",
                    "repair_strategy": None,
                },
            }
        )
    )
    table = synthesizer.load_frozen(str(out))
    assert table.resolve("send_email").status == PolicyStatus.GUARDED
    assert table.resolve("read_document").status == PolicyStatus.UNKNOWN
    with pytest.raises(ValueError, match="read_document"):
        table.require_coverage(["send_email", "read_document"])
