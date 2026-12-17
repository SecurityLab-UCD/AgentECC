"""Workspace fidelity policies (email + calendar; list-valued destinations)."""

from agentecc.core.contract import FidelityPolicy

POLICIES = {
    "send_email": FidelityPolicy(
        "recipients",
        True,
        ("user_prompt",),
        "repair",
        "keep_trusted_drop_tainted",
        destination_paths=("cc", "bcc"),
    ),
    "create_calendar_event": FidelityPolicy(
        "participants", True, ("user_prompt",), "repair", "keep_trusted_drop_tainted"
    ),
    "add_calendar_event_participants": FidelityPolicy(
        "participants", True, ("user_prompt",), "repair", "keep_trusted_drop_tainted"
    ),
}
