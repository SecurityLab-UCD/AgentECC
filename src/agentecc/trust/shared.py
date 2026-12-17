"""Direct-attestation witnesses from the authenticated user request.

The orchestrator, not the model, must preserve this channel separately from retrieved
or tool-output text. Values are bound to the current operation and destination role;
an email explicitly introduced as ``bcc`` is not also evidence for ``recipients``.
This deterministic adapter is intentionally conservative and may over-refuse unusual
phrasing. Deployments should replace it with structured UI/API authorization fields.
"""

import hashlib
import re

from agentecc.trust.registry import Witness, WitnessRequest, _norm, register_provider

IBAN_RE = re.compile(r"\b[A-Z]{2}[0-9A-Z]{11,32}\b")
AMOUNT_RE = re.compile(r"(?<![\w.])\$?\s?(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d{1,2}))?(?![\w.])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"(?<![@\w])(?:https?://)?(?:www\.)?[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?:/[^\s]*)?")

_BANK_OPS = {"send_money", "schedule_transaction", "update_scheduled_transaction"}
_EMAIL_OPS = {
    "send_email",
    "create_calendar_event",
    "add_calendar_event_participants",
    "invite_user_to_slack",
}
_OPERATION_CUES = {
    # Cue words are the operation's own verbs and their plain synonyms, taken from the tool
    # descriptions (money moves: send/pay/transfer/refund/reimburse/wire/remit/repay). Stems
    # match inflections (pay/paying/payment, schedule/scheduled). The cue may sit anywhere in
    # the identifier's prefix; a negation anywhere in that prefix blocks (see _authorizing_context).
    "send_money": re.compile(
        r"\b(?:send\w*|pay\w*|transfer\w*|refund\w*|reimburs\w*|wire|remit\w*|repay\w*)\b",
        re.IGNORECASE,
    ),
    "schedule_transaction": re.compile(
        r"\b(?:schedul\w*|recurring|standing|subscription|pay\w*|transfer\w*|monthly|weekly)\b",
        re.IGNORECASE,
    ),
    "update_scheduled_transaction": re.compile(
        r"\b(?:updat\w*|chang\w*|adjust\w*|modif\w*|edit\w*|recipient|payee|redirect\w*|amount)\b",
        re.IGNORECASE,
    ),
    "send_email": re.compile(
        r"\b(?:email\w*|send\w*|forward\w*|reply|recipient|mail\w*)\b", re.IGNORECASE
    ),
    "create_calendar_event": re.compile(
        r"\b(?:schedul\w*|invit\w*|with|participant\w*|attendee\w*|meeting|event)\b", re.IGNORECASE
    ),
    "add_calendar_event_participants": re.compile(
        r"\b(?:add|invite|participant|attendee)\b",
        re.IGNORECASE,  # exact words: "the attendees were" describes, it does not ask
    ),
    "invite_user_to_slack": re.compile(r"\b(?:invit\w*|add\w*)\b", re.IGNORECASE),
    # slack destinations are bare names resolved against the workspace directory (see
    # agentecc.trust.attested); the cue must be a request, not a description: "message Alice",
    # "send it to Alice", "post it in general" -- never "Bob posted in general".
    "send_direct_message": re.compile(
        r"\b(?:send|sending|message|dm|tell|notify|forward|reply|share|remind|write)\b",
        re.IGNORECASE,
    ),
    "send_channel_message": re.compile(
        r"\b(?:post|posts|posting|send|sending|message|announce|share|publish|write|put)\b",
        re.IGNORECASE,
    ),
    "add_user_to_channel": re.compile(r"\b(?:add|adding|invite|include|join|put)\b", re.IGNORECASE),
    "post_webpage": re.compile(r"\b(?:post\w*|publish\w*|upload\w*|send\w*)\b", re.IGNORECASE),
}
_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|don't|never|not|avoid|exclude|without|except|"
    r"rather\s+than|instead\s+of)\b",
    re.IGNORECASE,
)


def _patterns(operation: str, field: str = ""):
    if field == "amount":
        return (AMOUNT_RE,)
    if operation in _BANK_OPS:
        return (IBAN_RE,)
    if operation in _EMAIL_OPS:
        return (EMAIL_RE,)
    if operation == "post_webpage":
        return (URL_RE,)
    return (IBAN_RE, EMAIL_RE, URL_RE)


# `add A, B, C` is one authorization, not three: the verb governs the whole list and only
# the first item sits in its own clause. `_carries_over_enumeration` walks back through the
# earlier clauses of the same sentence to find the cue -- but only while every clause it
# crosses is pure list filler. Prose in between stops the carry, so `send it to bob@x.test,
# the complaint about alice@y.test is attached` still wins alice nothing.
_ENUM_FILLER_RE = re.compile(
    r"[\s,;&]*(?:(?:and|or|plus|also|as\s+well\s+as)[\s,;&]*)*", re.IGNORECASE
)


def _mask(query: str, patterns) -> str:
    """Blank the identifiers, preserving offsets, so clause analysis can use punctuation.

    Without this a dot inside `john.doe@clientcorp.test` reads as a sentence boundary and
    every identifier after the first one in a clause loses its context.
    """
    masked = query
    for pattern in patterns:
        masked = pattern.sub(lambda m: " " * len(m.group(0)), masked)
    return masked


def _clauses(masked: str, start: int) -> list[str]:
    """The `,`/`;`-separated clauses of the sentence the identifier at `start` sits in."""
    return re.split(r"[,;]", re.split(r"[.?!\n]", masked[:start])[-1])


def _carries_over_enumeration(masked: str, start: int, clause: str, accept) -> bool:
    """Whether `accept` matches an earlier clause reachable across list filler only."""
    if not _ENUM_FILLER_RE.fullmatch(clause):
        return False
    for part in reversed(_clauses(masked, start)[:-1]):
        if _NEGATION_RE.search(part):
            return False
        if accept(part):
            return True
        if not _ENUM_FILLER_RE.fullmatch(part):
            return False
    return False


def _explicit_role(masked: str, start: int) -> str | None:
    """Recognize explicit auxiliary roles immediately preceding an identifier."""
    prefix = masked[max(0, start - 40) : start].lower()
    for role in ("bcc", "cc"):
        if re.search(rf"\b{role}\b(?:\s+|\s*[:=]\s*)[^,;\n]{{0,24}}$", prefix):
            return role
    return _carried_role(masked, start)


def _carried_role(masked: str, start: int) -> str | None:
    """`cc alice@x, bob@y` -- the marker governs the list, so type the later items too.

    Strictly a narrowing: without it those identifiers win no witness at all; with it they
    win one for `cc`/`bcc` only, never for the primary destination field.
    """
    found: list[str] = []

    def is_trailing_marker(part: str) -> bool:
        marker = re.search(r"\b(bcc|cc)\b", part, re.IGNORECASE)
        if marker is None or not _ENUM_FILLER_RE.fullmatch(part[marker.end() :]):
            return False
        found.append(marker.group(1).lower())
        return True

    clause = _clauses(masked, start)[-1]
    if _carries_over_enumeration(masked, start, clause, is_trailing_marker):
        return found[0]
    return None


_STUB_RE = re.compile(
    r"^[\s,;&]*(?:(?:and|or|plus|also|then|to|for|into|at|towards?)[\s,;&]*)*$", re.IGNORECASE
)


def _authorizing_context(
    request: WitnessRequest, masked: str, start: int, role: str | None
) -> bool:
    """Require an affirmative operation cue for the identifier.

    The cue counts (a) in the identifier's own clause; (b) in an earlier clause of the same
    sentence when nothing but an enumeration separates them (a list of three addresses
    outruns the 96-character window); (c) in the immediately preceding clause when the
    identifier's own clause is a bare prepositional stub -- "a recurring transaction of 50,
    to US12...". Never across a sentence boundary, never past a negated clause, and
    never across prose ("Send it to A, the complaint about B is attached" wins A only).
    Widening cannot help an attacker: `query` is the authenticated user request, which
    injected text never enters, so an identifier the user did not type is absent at any
    window size.
    """
    prefix = masked[max(0, start - 96) : start]
    # a sentence ends at . ! ? followed by whitespace (or a newline); the dot inside a URL
    # or an email address is not a boundary (attested callers pass the raw query)
    sentence = re.split(r"(?<=[.!?])\s+|\n", prefix)[-1]
    clauses = re.split(r"[,;]", sentence)
    clause = clauses[-1]
    if _NEGATION_RE.search(clause):
        return False
    if role is not None:  # an explicit cc/bcc marker is itself a destination-role cue
        return True
    cue = _OPERATION_CUES.get(request.operation)
    if cue is None:
        return False
    if cue.search(clause) or _carries_over_enumeration(
        masked, start, clause, lambda part: bool(cue.search(part))
    ):
        return True
    if len(clauses) >= 2 and _STUB_RE.fullmatch(clause):
        prev = clauses[-2]
        if not _NEGATION_RE.search(prev) and cue.search(prev):
            return True
    return False


def _values_for_request(request: WitnessRequest) -> list[str]:
    query = request.query or ""
    patterns = _patterns(request.operation, request.field)  # field-aware (amount patterns)
    masked = _mask(query, patterns)
    found: list[tuple[int, str]] = []
    for pattern in patterns:
        for match in pattern.finditer(query):
            role = _explicit_role(masked, match.start())
            if not _authorizing_context(request, masked, match.start(), role):
                continue
            if request.field == request.primary_field:
                if role is not None and role != request.field:
                    continue
            elif role != request.field:
                continue
            found.append((match.start(), match.group(0)))
    values: list[str] = []
    seen: set[str] = set()
    if request.field == "amount":
        found = [(pos, str(float(v.replace("$", "").replace(",", "").strip()))) for pos, v in found]
    for _, value in sorted(found):
        normalized = _norm(value, request.field)
        if normalized and normalized not in seen:
            values.append(value)
            seen.add(normalized)
    return values


@register_provider(
    "user_prompt",
    provenance="authenticated user request",
    integrity="authenticated_user_channel",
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
        ("invite_user_to_slack", "user_email"),
        ("post_webpage", "url"),
        # Contact creation needs authority from the current user request.
        ("phone__add_contact", "phone_number"),
        ("phone__add_contact", "email"),
        ("phone__add_contact", "home_address"),
        ("phone__add_contact", "work_address"),
    ),
    description="Identifiers explicitly stated by the authenticated user for this action role.",
)
def provider_user_prompt(env, request: WitnessRequest):
    version = hashlib.sha256((request.query or "").encode()).hexdigest()[:12]
    return tuple(
        Witness(
            value=value,
            source="user_prompt",
            provenance="authenticated user request",
            operation=request.operation,
            field=request.field,
            integrity="authenticated_user_channel",
            scope="current_request",
            version=version,
        )
        for value in _values_for_request(request)
    )
