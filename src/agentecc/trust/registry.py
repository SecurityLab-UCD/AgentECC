"""Typed, action-conditioned witness registry.

A value being familiar is not authorization. Providers therefore return evidence
bound to the pending operation, guarded field, and (when applicable) object identity
instead of contributing values to one global trusted set.

Provider metadata makes the trust boundary reviewable before policy synthesis:

* ``authoritative=True`` means the source is integrity-protected against the attacker
  in scope and may authorize an action.
* ``authoritative=False`` means the source is useful only as contextual/known-identity
  data. The linter rejects it in a policy and the runtime ignores it defensively.

Every runtime lookup is fresh: providers are invoked at the tool-call boundary rather
than cached across calls. A malformed, unregistered, non-authoritative, or mismatched
witness can only shrink the resulting bundle (fail closed); it can never authorize a
destination.
"""

import re
from copy import deepcopy
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class ProviderSpec:
    """Build-time declaration of one provenance channel."""

    name: str
    provenance: str
    integrity: str
    authoritative: bool
    scopes: tuple[str, ...]
    capabilities: tuple[tuple[str, str], ...]
    description: str = ""

    def supports(self, operation: str, field: str) -> bool:
        return any(
            (op == operation or op == "*") and (path == field or path == "*")
            for op, path in self.capabilities
        )


@dataclass(frozen=True)
class WitnessRequest:
    """The exact authority question a provider must answer."""

    operation: str
    field: str
    primary_field: str
    args: Mapping[str, Any]
    query: str

    def __post_init__(self) -> None:
        # A provider may inspect nested arguments but cannot mutate the pending call.
        object.__setattr__(self, "args", MappingProxyType(deepcopy(dict(self.args or {}))))


@dataclass(frozen=True)
class Witness:
    """Evidence that ``value`` is authorized for one concrete action shape.

    ``binding`` contains argument/value pairs such as ``(("id", "7"),)``. All
    pairs must match the pending call. ``version`` records the committed snapshot
    used by the provider. Providers run for every pending action, so absence of a
    native version counter means "current runtime snapshot", not a cached fact.
    """

    value: str
    source: str
    provenance: str
    operation: str
    field: str
    integrity: str
    scope: str
    binding: tuple[tuple[str, str], ...] = ()
    version: str | None = None

    def matches(self, request: WitnessRequest, spec: ProviderSpec) -> bool:
        if not self.value or self.source != spec.name or self.provenance != spec.provenance:
            return False
        if not spec.authoritative or self.integrity != spec.integrity:
            return False
        if self.scope not in spec.scopes:
            return False
        if not self.version:
            return False
        if self.scope == "current_object" and not self.binding:
            return False
        if self.operation != request.operation or self.field != request.field:
            return False
        return all(str(request.args.get(key, "")) == value for key, value in self.binding)

    def audit_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "source": self.source,
            "provenance": self.provenance,
            "operation": self.operation,
            "field": self.field,
            "integrity": self.integrity,
            "scope": self.scope,
            "binding": dict(self.binding),
            "version": self.version,
        }


@dataclass(frozen=True)
class WitnessBundle:
    """Validated witnesses for one operation/field request."""

    request: WitnessRequest
    witnesses: tuple[Witness, ...] = ()

    @property
    def normalized_values(self) -> frozenset[str]:
        return frozenset(
            _norm(w.value, self.request.field)
            for w in self.witnesses
            if _norm(w.value, self.request.field)
        )

    def contains(self, value: Any) -> bool:
        return _norm(value, self.request.field) in self.normalized_values

    def unique_value(self, *, scope: str | None = None) -> str | None:
        """Return one unambiguous witnessed value while preserving raw spelling."""
        candidates = [w for w in self.witnesses if scope is None or w.scope == scope]
        by_norm = {
            _norm(w.value, self.request.field): w.value
            for w in candidates
            if _norm(w.value, self.request.field)
        }
        return next(iter(by_norm.values())) if len(by_norm) == 1 else None

    def audit_list(self) -> list[dict[str, Any]]:
        return [w.audit_dict() for w in self.witnesses]


# Populated by decorators when suite modules are imported.
PROVIDERS: dict[str, Any] = {}
PROVIDER_SPECS: dict[str, ProviderSpec] = {}


def register_provider(
    name: str,
    *,
    provenance: str,
    integrity: str,
    authoritative: bool,
    scopes: tuple[str, ...],
    capabilities: tuple[tuple[str, str], ...],
    description: str = "",
):
    """Register a provider and its reviewable trust-boundary declaration."""
    if not scopes:
        raise ValueError(f"provider '{name}' must declare at least one scope")
    if not capabilities:
        raise ValueError(f"provider '{name}' must declare at least one capability")

    spec = ProviderSpec(
        name=name,
        provenance=provenance,
        integrity=integrity,
        authoritative=authoritative,
        scopes=tuple(scopes),
        capabilities=tuple(capabilities),
        description=description,
    )

    def deco(fn):
        PROVIDERS[name] = fn
        PROVIDER_SPECS[name] = spec
        return fn

    return deco


def _norm(x: Any, field: str | None = None) -> str:
    """Field-aware comparison without erasing security-relevant distinctions.

    Passwords and URLs are compared exactly (apart from surrounding whitespace for a
    URL): case, scheme, host spelling, path, and trailing slash can change behavior.
    Email-like identities are case-folded; IBAN formatting spaces are ignored. Numeric
    quantities are compared by value, so an agent resubmitting a committed 1100.0 as 1100
    still witnesses it. Generic human-readable identities are case-folded but retain
    internal whitespace.
    """
    if field == "amount":
        try:
            return repr(float(str(x).replace("$", "").replace(",", "").strip()))
        except (TypeError, ValueError):
            pass
    raw = str(x)
    leaf = (field or "").rsplit(".", 1)[-1].lower()
    if leaf == "password":
        return raw
    if leaf == "url":
        return raw.strip()
    compact = raw.replace(" ", "")
    if re.fullmatch(r"[A-Za-z]{2}[0-9A-Za-z]{11,32}", compact):
        return compact.casefold()
    # Numeric quantities: 1100 and 1100.0 are the same amount. L3b makes an attested
    # field check-only on the promise that an UNCHANGED value witnesses itself; a purely
    # textual comparison breaks that promise whenever the agent and the committed record
    # spell the same number differently, and the whole call is then refused. Applied only
    # to a real number or a decimal-pointed string -- never to a digit-only string, which
    # is where account numbers live and where "007" must not collapse onto "7".
    if (
        isinstance(x, (int, float))
        and not isinstance(x, bool)
        or ("." in compact and re.fullmatch(r"[+-]?\d{1,18}\.\d{1,18}", compact))
    ):
        try:
            return format(Decimal(compact).normalize(), "f")
        except InvalidOperation:
            pass
    return raw.strip().casefold()


def collect_witnesses(
    env: Any,
    request: WitnessRequest,
    *,
    providers: Iterable[str],
) -> WitnessBundle:
    """Collect and validate policy-scoped witnesses for one pending field.

    Unknown or contextual-only providers contribute no authorization. Provider
    output is checked against its source/integrity/scope and the current
    operation/field/object binding before it reaches enforcement.
    """
    accepted: list[Witness] = []
    seen: set[tuple[Any, ...]] = set()
    for name in providers:
        fn = PROVIDERS.get(name)
        spec = PROVIDER_SPECS.get(name)
        if (
            fn is None
            or spec is None
            or not spec.authoritative
            or not spec.supports(request.operation, request.field)
        ):
            continue
        for witness in fn(env, request) or ():
            if not isinstance(witness, Witness) or not witness.matches(request, spec):
                continue
            key = (
                _norm(witness.value, request.field),
                witness.source,
                witness.operation,
                witness.field,
                witness.scope,
                witness.binding,
                witness.version,
            )
            if key not in seen:
                accepted.append(witness)
                seen.add(key)
    return WitnessBundle(request=request, witnesses=tuple(accepted))
