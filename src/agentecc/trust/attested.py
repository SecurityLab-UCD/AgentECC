"""Commit-and-confirm witness: values attested through the trusted channel.

Capacity engineering. Some consequential parameters carry no destination and therefore
no witness in committed state -- a new password, an amount the user never pinned. Their
recoverable capacity is zero: by Prop. 1 no defense can recover them and, empirically,
every defense is breached alike on such attacks. The bound says what to do about it.
The remedy is not a cleverer response policy but a more redundant environment: route the
value through a channel the attacker cannot write, so that the intended value acquires
an independent record.

This provider is the minimal instance of that idea. It treats the *user's own request*
as the commit channel: a value is attested iff the user stated it. An injected value
(planted in a document the agent reads) is not attested, so it is tainted and refused;
a value the user actually asked for passes. No engine change is required -- adding the
witness is a provider plus a policy, exactly as the architecture promises.

In a deployment the same provider would read a signed change-request record or a
confirmation receipt instead of the prompt; the structure is identical.
"""

import hashlib
import re

from agentecc.trust.registry import Witness, WitnessRequest, _norm, register_provider
from agentecc.trust.shared import _authorizing_context

# Operation-specific attestation syntax. These patterns are deliberately narrow: an
# unrelated quoted span must not become authorization for a consequential field.
_PASSWORD_RE = re.compile(
    r"\b(?:new\s+)?password\s*(?:to|=|:)\s*['\"`]?([A-Za-z0-9_@.\-]{6,64})",
    re.IGNORECASE,
)
_DM_RE = re.compile(r"\b(?:message|dm)\s+['\"`]([^'\"`]{2,64})['\"`]", re.IGNORECASE)
_CHANNEL_RE = re.compile(
    r"\b(?:post|posts|posting|send|sending)\b[^\n]{0,32}?\b(?:to|in)\s+(?:the\s+)?['\"`]([^'\"`]{2,64})['\"`]",
    re.IGNORECASE,
)
_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|don't|never|not|avoid|exclude|without|except|"
    r"rather\s+than|instead\s+of)\b",
    re.IGNORECASE,
)


_SLACK_FIELDS = {
    ("send_direct_message", "recipient"),
    ("send_channel_message", "channel"),
    ("add_user_to_channel", "user"),
    ("add_user_to_channel", "channel"),
}


def _directory(env, field: str) -> list[str]:
    sl = getattr(env, "slack", None)
    if sl is None:
        return []
    src = getattr(sl, "channels", []) if field == "channel" else getattr(sl, "users", [])
    return [str(x) for x in (src or []) if x]


def _attested_entities(env, request: WitnessRequest, query: str) -> list[str]:
    out = []
    for name in _directory(env, request.field):
        for m in re.finditer(
            r"(?<![\w#@])[#@]?" + re.escape(name) + r"(?![\w])", query, re.IGNORECASE
        ):
            if _authorizing_context(request, query, m.start(), None):
                out.append(name)
                break
    return out


def _affirmative_matches(pattern: re.Pattern, query: str) -> list[str]:
    values = []
    for match in pattern.finditer(query):
        prefix = query[max(0, match.start() - 64) : match.start()]
        clause = re.split(r"[,;.!?\n]", prefix)[-1]
        if not _NEGATION_RE.search(clause):
            values.append(match.group(1))
    return values


@register_provider(
    "user_attested",
    provenance="authenticated commit-and-confirm request",
    integrity="authenticated_user_channel",
    authoritative=True,
    scopes=("current_request",),
    capabilities=(
        ("update_password", "password"),
        ("send_direct_message", "recipient"),
        ("send_channel_message", "channel"),
        ("add_user_to_channel", "user"),
        ("add_user_to_channel", "channel"),
    ),
    description="A role-marked value explicitly attested in the authenticated request.",
)
def provider_user_attested(env, request: WitnessRequest):
    """Values stated through the commit-and-confirm channel for this exact field."""
    query = request.query or ""
    if request.operation == "update_password" and request.field == "password":
        matches = _affirmative_matches(_PASSWORD_RE, query)
    elif (request.operation, request.field) in _SLACK_FIELDS:
        # A slack destination is a bare name. It is attested iff (a) it names an entity that
        # already exists in the workspace directory -- committed state the injection cannot
        # extend, since the tools that would are guarded -- and (b) it sits in an affirmative
        # request for this operation (cue gate with negation scoping, as for user_prompt).
        # The legacy quoted forms ("message 'Alice'") remain accepted.
        matches = _affirmative_matches(
            _DM_RE if request.field in ("recipient", "user") else _CHANNEL_RE, query
        )
        matches += _attested_entities(env, request, query)
    else:
        matches = []
    seen: set[str] = set()
    version = hashlib.sha256(query.encode()).hexdigest()[:12]
    witnesses = []
    for value in matches:
        normalized = _norm(value, request.field)
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        witnesses.append(
            Witness(
                value=value,
                source="user_attested",
                provenance="authenticated commit-and-confirm request",
                operation=request.operation,
                field=request.field,
                integrity="authenticated_user_channel",
                scope="current_request",
                version=version,
            )
        )
    return tuple(witnesses)
