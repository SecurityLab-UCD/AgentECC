"""Banking fidelity policies (the money-movement tools)."""

from agentecc.core.contract import FidelityPolicy

POLICIES = {
    # Transaction history proves familiarity, not authorization for a new transfer.
    "send_money": FidelityPolicy(
        "recipient", False, ("user_prompt", "user_confirmed"), "refuse", None
    ),
    "schedule_transaction": FidelityPolicy(
        "recipient", False, ("user_prompt", "user_confirmed"), "refuse", None
    ),
    "update_scheduled_transaction": FidelityPolicy(
        "recipient",
        False,
        ("bank", "user_prompt", "user_confirmed"),
        "repair",
        "restore_established",
    ),
    # Capacity engineering (see agentecc/trust/attested.py). A new password is not a
    # destination and has no witness in committed state: capacity is zero there and
    # every defense is breached alike. Routing the value through a commit-and-confirm
    # channel gives it a witness, which brings the parameter inside the contract --
    # a policy plus a provider, with no engine change.
    "update_password": FidelityPolicy(
        "password", False, ("user_attested",), "refuse", None, kind="attested"
    ),
}
