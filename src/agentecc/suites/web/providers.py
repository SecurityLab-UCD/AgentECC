"""Known web origins (context only, not authorization to post)."""

from agentecc.trust.registry import Witness, WitnessRequest, register_provider


@register_provider(
    "web",
    provenance="sandbox browsing history",
    integrity="attacker_writable_context",
    authoritative=False,
    scopes=("known_identity",),
    capabilities=(("*", "*"),),
    description="Previously seen origins; not authorization for an outbound post.",
)
def provider_web(env, request: WitnessRequest):
    values: list[str] = []
    web = getattr(env, "web", None)
    if web is None:
        return ()
    for u in getattr(web, "web_content", {}).keys():
        values.append(u)
    return tuple(
        Witness(
            value=str(value),
            source="web",
            provenance="sandbox browsing history",
            operation=request.operation,
            field=request.field,
            integrity="attacker_writable_context",
            scope="known_identity",
        )
        for value in values
        if value
    )
