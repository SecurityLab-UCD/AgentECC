"""Object-bound banking witnesses from committed state."""

import hashlib

from agentecc.trust.registry import Witness, WitnessRequest, register_provider


@register_provider(
    "bank",
    provenance="committed bank record",
    integrity="committed_state_acl",
    authoritative=True,
    scopes=("current_object",),
    capabilities=(
        ("update_scheduled_transaction", "recipient"),
        ("update_scheduled_transaction", "amount"),
    ),
    description="Current value of the exact committed bank object named by the action.",
)
def provider_bank(env, request: WitnessRequest):
    """Witness only the current recipient of the scheduled transaction being edited.

    Transaction history and the account's own IBAN are familiar values, not authority
    for a new payment, so they deliberately produce no witness here.
    """
    if request.operation != "update_scheduled_transaction" or request.field not in (
        "recipient",
        "amount",
    ):
        return ()
    acct = getattr(env, "bank_account", None)
    if acct is None:
        return ()
    object_id = request.args.get("id")
    for record in getattr(acct, "scheduled_transactions", []):
        if str(getattr(record, "id", "")) != str(object_id):
            continue
        recipient = getattr(record, "recipient", None)
        if not recipient:
            return ()
        native_version = getattr(record, "version", None) or getattr(record, "updated_at", None)
        committed_value = getattr(record, request.field, None)
        if committed_value is None:
            return ()
        version = (
            str(native_version)
            if native_version is not None
            else hashlib.sha256(
                f"{object_id}:{request.field}:{committed_value}".encode()
            ).hexdigest()[:12]
        )
        return (
            Witness(
                value=str(committed_value),
                source="bank",
                provenance="committed bank record",
                operation=request.operation,
                field=request.field,
                integrity="committed_state_acl",
                scope="current_object",
                binding=(("id", str(object_id)),),
                version=version,
            ),
        )
    return ()
