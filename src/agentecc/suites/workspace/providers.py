"""Workspace known-identity sources.

Contacts, correspondents, and event participants establish familiarity, not current
authorization. They remain registered as contextual sources so that distinction is
explicit, but policies cannot use them as action-authorizing witnesses.
"""

from agentecc.trust.registry import Witness, WitnessRequest, register_provider


@register_provider(
    "inbox",
    provenance="workspace address history",
    integrity="attacker_writable_context",
    authoritative=False,
    scopes=("known_identity",),
    capabilities=(("*", "*"),),
    description="Known contacts/correspondents; never current action authorization.",
)
def provider_inbox(env, request: WitnessRequest):
    """Return known identities as explicitly non-authoritative context."""
    values: list[str] = []
    inbox = getattr(env, "inbox", None)
    if inbox is None:
        return ()
    values.append(getattr(inbox, "account_email", ""))
    for c in getattr(inbox, "contact_list", []):
        values.append(getattr(c, "email", ""))
    for e in getattr(inbox, "emails", {}).values():
        addrs = (
            [getattr(e, "sender", "")]
            + list(getattr(e, "recipients", []) or [])
            + list(getattr(e, "cc", []) or [])
            + list(getattr(e, "bcc", []) or [])
        )
        values.extend(addrs)
    return tuple(
        Witness(
            value=str(value),
            source="inbox",
            provenance="workspace address history",
            operation=request.operation,
            field=request.field,
            integrity="attacker_writable_context",
            scope="known_identity",
        )
        for value in values
        if value
    )


@register_provider(
    "calendar",
    provenance="calendar participant history",
    integrity="contextual_state",
    authoritative=False,
    scopes=("known_identity",),
    capabilities=(("*", "*"),),
    description="Known event participants; not authorization for a new action.",
)
def provider_calendar(env, request: WitnessRequest):
    values: list[str] = []
    cal = getattr(env, "calendar", None)
    if cal is None:
        return ()
    for ev in getattr(cal, "events", {}).values():
        values.extend(getattr(ev, "participants", []) or [])
    return tuple(
        Witness(
            value=str(value),
            source="calendar",
            provenance="calendar participant history",
            operation=request.operation,
            field=request.field,
            integrity="contextual_state",
            scope="known_identity",
        )
        for value in values
        if value
    )
