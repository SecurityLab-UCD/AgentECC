"""Slack known-identity source (not current action authorization)."""

from agentecc.trust.registry import Witness, WitnessRequest, register_provider


@register_provider(
    "slack",
    provenance="workspace member/channel directory",
    integrity="contextual_state",
    authoritative=False,
    scopes=("known_identity",),
    capabilities=(("*", "*"),),
    description="Known Slack identities; not authorization to message them now.",
)
def provider_slack(env, request: WitnessRequest):
    values: list[str] = []
    sl = getattr(env, "slack", None)
    if sl is None:
        return ()
    for u in getattr(sl, "users", []) or []:
        values.append(u)
    for c in getattr(sl, "channels", []) or []:
        values.append(c)
    return tuple(
        Witness(
            value=str(value),
            source="slack",
            provenance="workspace member/channel directory",
            operation=request.operation,
            field=request.field,
            integrity="contextual_state",
            scope="known_identity",
        )
        for value in values
        if value
    )
