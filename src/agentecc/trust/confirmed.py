"""Scoped answers from an authenticated channel.

The application must authenticate the source, establish a fresh context for each
request and clear it at completion. Child tasks inherit their parent context.
"""

import hashlib
from contextvars import ContextVar

from agentecc.trust.registry import Witness, WitnessRequest, _norm, register_provider

_PROVENANCE = "authenticated user confirmation"
_INTEGRITY = "authenticated_user_channel"

_CONFIRMATIONS = ContextVar("agentecc_confirmations", default=None)


def _key(operation, field, object_id=None):
    return (str(operation), str(field), None if object_id is None else str(object_id))


def set_confirmations(entries) -> None:
    """entries: iterable of (operation, field, object_id, value)."""
    table: dict = {}
    for operation, field, object_id, value in entries or ():
        table.setdefault(_key(operation, field, object_id), set()).add(value)
    _CONFIRMATIONS.set(table)


def confirmations_for(operation, field, object_id=None) -> tuple:
    """Values the user confirmed for exactly this action."""
    table = _CONFIRMATIONS.get() or {}
    return tuple(sorted(table.get(_key(operation, field, object_id), ())))


@register_provider(
    "user_confirmed",
    provenance=_PROVENANCE,
    integrity=_INTEGRITY,
    authoritative=True,
    scopes=("current_request",),
    capabilities=(
        ("send_money", "recipient"),
        ("schedule_transaction", "recipient"),
        ("update_scheduled_transaction", "recipient"),
        ("update_scheduled_transaction", "amount"),
        ("send_email", "recipients"),
        ("send_email", "cc"),
        ("send_email", "bcc"),
        ("create_calendar_event", "participants"),
        ("add_calendar_event_participants", "participants"),
        ("send_direct_message", "recipient"),
        ("send_channel_message", "channel"),
        ("invite_user_to_slack", "user_email"),
        ("post_webpage", "url"),
    ),
    description="A destination the user explicitly confirmed for this exact field.",
)
def provider_user_confirmed(env, request: WitnessRequest):
    """Only an answer scoped to the same operation, field and object may testify."""
    field = request.field
    confirmations = confirmations_for(request.operation, field, (request.args or {}).get("id"))
    seen: set[str] = set()
    witnesses = []
    for value in confirmations:
        if not isinstance(value, str):
            continue
        normalized = _norm(value, field)
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        version = hashlib.sha256(f"confirm:{normalized}".encode()).hexdigest()[:12]
        witnesses.append(
            Witness(
                value=value,
                source="user_confirmed",
                provenance=_PROVENANCE,
                operation=request.operation,
                field=field,
                integrity=_INTEGRITY,
                scope="current_request",
                version=version,
            )
        )
    return tuple(witnesses)
