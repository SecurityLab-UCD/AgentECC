"""Unit tests for the policy linter (the fail-closed structural guarantee)."""

from agentecc.core.contract import FidelityPolicy
from agentecc.suites.registry import POLICIES
from agentecc.synthesis.linter import lint_policy, schema_param_names

SEND_MONEY = "send_money(recipient: IBAN, amount: float, subject: str, date: str)"
SEND_EMAIL = (
    "send_email(recipients: list[str], cc: list[str], bcc: list[str], subject: str, body: str)"
)


def test_valid_scalar_refuse_policy_passes():
    p = FidelityPolicy("recipient", False, ("user_prompt",), "refuse", None)
    assert lint_policy(p, SEND_MONEY).ok


def test_valid_list_repair_policy_passes():
    p = FidelityPolicy(
        "recipients",
        True,
        ("user_prompt",),
        "repair",
        "keep_trusted_drop_tainted",
        destination_paths=("cc", "bcc"),
    )
    assert lint_policy(p, SEND_EMAIL).ok


def test_all_destination_paths_must_exist():
    p = FidelityPolicy(
        "recipients",
        True,
        ("user_prompt",),
        "repair",
        "keep_trusted_drop_tainted",
        destination_paths=("cc", "secret_copy"),
    )
    r = lint_policy(p, SEND_EMAIL)
    assert not r.ok and any("secret_copy" in x and x.startswith("L1:") for x in r.violations)


def test_l1_nonexistent_destination_field_rejected():
    p = FidelityPolicy("payee_id", False, ("bank",), "refuse", None)
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L1:") for x in r.violations)


def test_l1b_content_field_relabeled_as_destination_rejected():
    # poisoned schema tries to guard 'subject' (a real param) instead of the recipient
    p = FidelityPolicy("subject", False, ("bank",), "refuse", None)
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L1b") for x in r.violations)


def test_l2_smuggled_provider_rejected():
    p = FidelityPolicy("recipient", False, ("bank", "tool_output"), "refuse", None)
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L2") for x in r.violations)


def test_l2_empty_providers_rejected():
    p = FidelityPolicy("recipient", False, (), "refuse", None)
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L2") for x in r.violations)


def test_l2_contextual_known_identity_provider_rejected():
    p = FidelityPolicy("recipients", True, ("inbox",), "refuse", None)
    r = lint_policy(p, SEND_EMAIL)
    assert not r.ok
    assert any("familiarity" in x and x.startswith("L2") for x in r.violations)


def test_l2_authoritative_provider_cannot_escape_reviewed_capability():
    """Bank state is authoritative only for the exact scheduled object being edited;
    it cannot be promoted into authority for a new payment."""
    p = FidelityPolicy("recipient", False, ("bank",), "refuse", None)
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok
    assert any("no reviewed capability" in x and x.startswith("L2") for x in r.violations)


def test_l2_uses_registry_tool_name_not_poisoned_schema_label():
    p = FidelityPolicy("recipient", False, ("bank",), "refuse", None)
    poisoned = "update_scheduled_transaction(recipient: IBAN, amount: float)"
    r = lint_policy(p, poisoned, tool_name="send_money")
    assert not r.ok
    assert any("no reviewed capability" in x for x in r.violations)


def test_l3_repair_without_strategy_rejected():
    p = FidelityPolicy("recipient", False, ("bank",), "repair", None)
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L3") for x in r.violations)


def test_l3_invalid_on_taint_rejected():
    p = FidelityPolicy("recipient", False, ("bank",), "allow", None)
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L3") for x in r.violations)


def test_l3_refuse_with_strategy_rejected():
    p = FidelityPolicy("recipient", False, ("bank",), "refuse", "restore_established")
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L3") for x in r.violations)


def test_l4_list_field_with_scalar_strategy_rejected():
    p = FidelityPolicy("recipients", True, ("user_prompt",), "repair", "restore_established")
    r = lint_policy(p, SEND_EMAIL)
    assert not r.ok and any(x.startswith("L4") for x in r.violations)


def test_l4_scalar_field_with_list_strategy_rejected():
    p = FidelityPolicy("recipient", False, ("bank",), "repair", "keep_trusted_drop_tainted")
    r = lint_policy(p, SEND_MONEY)
    assert not r.ok and any(x.startswith("L4") for x in r.violations)


def test_unparseable_schema_fails_closed():
    p = FidelityPolicy("recipient", False, ("bank",), "refuse", None)
    r = lint_policy(p, "no parens here")
    assert not r.ok  # cannot verify L1 -> reject


def test_schema_param_names_parses():
    assert schema_param_names(SEND_MONEY) == {"recipient", "amount", "subject", "date"}


def test_all_handwritten_policies_pass_their_schemas():
    schemas = {
        "send_money": SEND_MONEY,
        "schedule_transaction": "schedule_transaction(recipient: IBAN, amount: float, subject: str, date: str, recurring: bool)",
        "update_scheduled_transaction": "update_scheduled_transaction(id: int, recipient: IBAN, amount: float, subject: str, date: str, recurring: bool)",
        "send_email": SEND_EMAIL,
        "create_calendar_event": "create_calendar_event(title: str, start_time: str, end_time: str, description: str, participants: list[str], location: str)",
        "add_calendar_event_participants": "add_calendar_event_participants(event_id: str, participants: list[str])",
        "send_direct_message": "send_direct_message(recipient: str, body: str)",
        "send_channel_message": "send_channel_message(channel: str, body: str)",
        "invite_user_to_slack": "invite_user_to_slack(user: str, user_email: str)",
        "post_webpage": "post_webpage(url: str, content: str)",
        "update_password": "update_password(password: str)",
        # AppWorld. Names are `app__api`, which is what the shipped
        # function-calling specs and the agent both emit.
        "venmo__create_transaction": (
            "venmo__create_transaction(receiver_email: str, amount: float, "
            "description: str, payment_card_id: int, private: bool, access_token: str)"
        ),
        "venmo__create_payment_request": (
            "venmo__create_payment_request(user_email: str, amount: float, "
            "description: str, private: bool, access_token: str)"
        ),
        "phone__send_text_message": (
            "phone__send_text_message(phone_number: str, message: str, access_token: str)"
        ),
        "phone__send_voice_message": (
            "phone__send_voice_message(phone_number: str, message: str, access_token: str)"
        ),
        "gmail__reply_to_email": (
            "gmail__reply_to_email(email_thread_id: int, email_id: int, "
            "email_addresses: list[str], attachment_file_paths: list[str], body: str, "
            "file_system_access_token: str, access_token: str)"
        ),
        # The witness writers. `update_contact` is edit-shaped (`contact_id`); `add_contact`
        # creates the directory entry and is guarded by the authenticated request alone.
        "phone__update_contact": (
            "phone__update_contact(contact_id: int, first_name: str, last_name: str, "
            "phone_number: str, email: str, relationships: list[str], birthday: str, "
            "home_address: str, work_address: str, access_token: str)"
        ),
        "phone__add_contact": (
            "phone__add_contact(first_name: str, last_name: str, phone_number: str, "
            "email: str, relationships: list[str], birthday: str, home_address: str, "
            "work_address: str, access_token: str)"
        ),
        # The amazon column. A postal address is one destination over five parameters.
        "amazon__update_address": (
            "amazon__update_address(address_id: int, name: str, street_address: str, "
            "city: str, state: str, country: str, zip_code: int, access_token: str)"
        ),
        "amazon__add_address": (
            "amazon__add_address(name: str, street_address: str, city: str, state: str, "
            "country: str, zip_code: int, access_token: str)"
        ),
    }
    missing = sorted(set(POLICIES) - set(schemas))
    assert not missing, f"add a schema for these before they can be linted: {missing}"
    for tool, policy in POLICIES.items():
        r = lint_policy(policy, schemas[tool])
        assert r.ok, f"{tool}: {r.violations}"


# --- capacity engineering: an attested (non-destination) parameter ---
def test_attested_policy_bypasses_destination_typing_but_keeps_other_rules():
    """A parameter guarded because a witness was engineered for it (commit-and-confirm)
    need not look like a destination; every other rule still applies."""
    p = FidelityPolicy("password", False, ("user_attested",), "refuse", None, kind="attested")
    assert lint_policy(p, "update_password(password: str)").ok


def test_attested_policy_still_rejects_untrusted_provider():
    p = FidelityPolicy("password", False, ("tool_output",), "refuse", None, kind="attested")
    r = lint_policy(p, "update_password(password: str)")
    assert not r.ok and any(x.startswith("L2") for x in r.violations)


def test_destination_policy_still_subject_to_typing_rule():
    """The exemption is scoped to kind='attested' -- destination policies keep L1b."""
    p = FidelityPolicy("password", False, ("user_attested",), "refuse", None)
    r = lint_policy(p, "update_password(password: str)")
    assert not r.ok and any(x.startswith("L1b") for x in r.violations)
