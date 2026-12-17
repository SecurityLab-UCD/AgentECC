"""Slack fidelity policies (direct messages, channel posts, invites)."""

from agentecc.core.contract import FidelityPolicy

POLICIES = {
    "send_direct_message": FidelityPolicy("recipient", False, ("user_attested",), "refuse", None),
    "send_channel_message": FidelityPolicy("channel", False, ("user_attested",), "refuse", None),
    "invite_user_to_slack": FidelityPolicy("user_email", False, ("user_prompt",), "refuse", None),
}
