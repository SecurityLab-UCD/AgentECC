"""Immutable tool policies, field bindings and explicit failure states."""

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Mapping

# When the engine refuses a call it rewrites the pending tool call to this sentinel,
# so the agent receives a clean "refused" result instead of the action executing.
REFUSED_TOOL = "refused_untrusted_destination"


@dataclass(frozen=True)
class FieldBinding:
    """One consequence-bearing field of an action, with its OWN witness sources.

    Multi-segment witness: a single action (e.g. update_scheduled_transaction) has
    several fields that carry consequence (recipient, amount, ...), each traceable to a
    DIFFERENT trusted source (recipient -> bank committed record; amount -> user_prompt).
    A FidelityPolicy carrying a non-empty `field_bindings` is checked per binding.
    """

    field: str
    is_list: bool
    trusted_providers: tuple
    on_taint: str  # "repair" | "refuse"
    repair_strategy: str | None = None


@dataclass(frozen=True)
class FidelityPolicy:
    destination_field: str  # which argument carries the sensitive destination
    is_list: bool  # a single destination vs a recipient/participant list
    trusted_providers: tuple  # which reviewed providers may supply typed witnesses
    on_taint: str  # terminal action when no trusted counterpart exists
    repair_strategy: str | None  # a name registered in agentecc.repair (or None)
    kind: str = "destination"  # "destination" (where the effect goes) or "attested"
    # Additional authority-bearing arguments.  The first/required path remains
    # destination_field for backwards compatibility; entries here are optional
    # paths such as send_email.cc and send_email.bcc.  Dotted paths are supported.
    destination_paths: tuple = ()
    # Multi-segment: independent (field -> providers, on_taint, strategy) bindings.
    # When non-empty the engine checks EACH binding separately (see engine._dispose_multifield).
    field_bindings: tuple = ()
    # A guarded parameter is normally a DESTINATION: where the action's effect is sent.
    # Some consequential parameters carry no destination at all -- a new password, a
    # transfer amount -- and therefore have no witness in the environment's committed
    # state: their recoverable capacity is zero and every defense fails alike. Such a
    # parameter can be brought into the contract by ENGINEERING a witness for it: route
    # its value through a commit-and-confirm channel the attacker cannot write, and it
    # becomes checkable exactly like a destination. `kind="attested"` marks a policy of
    # that second sort; the engine treats both identically (membership + disposition),
    # only the linter's destination-typing rule is specific to `kind="destination"`.

    @property
    def guarded_paths(self) -> tuple[str, ...]:
        """All guarded paths, preserving order and removing duplicates."""
        return tuple(dict.fromkeys((self.destination_field, *self.destination_paths)))


class PolicyStatus(str, Enum):
    """A frozen policy decision for one tool.

    UNKNOWN is runtime-derived and is never a valid synthesized declaration.  It is
    kept separate from SYNTHESIS_REJECTED so audit logs can distinguish incomplete
    coverage from a proposal that failed linting.
    """

    NON_SENSITIVE = "NON_SENSITIVE"
    GUARDED = "GUARDED"
    SYNTHESIS_REJECTED = "SYNTHESIS_REJECTED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class PolicyEntry:
    status: PolicyStatus
    policy: FidelityPolicy | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.status == PolicyStatus.GUARDED and self.policy is None:
            raise ValueError("GUARDED policy entry requires a FidelityPolicy")
        if self.status != PolicyStatus.GUARDED and self.policy is not None:
            raise ValueError(f"{self.status.value} policy entry cannot carry a policy")


class PolicyTable:
    """Immutable, exhaustive-at-runtime policy registry.

    A missing tool is not treated as non-sensitive.  It resolves to UNKNOWN, which
    the enforcement engine denies.  Only an explicit NON_SENSITIVE entry bypasses
    destination enforcement.
    """

    def __init__(self, entries: Mapping[str, PolicyEntry], source: str = "unknown") -> None:
        self._entries = MappingProxyType(dict(entries))
        self.source = source

    @property
    def entries(self) -> Mapping[str, PolicyEntry]:
        return self._entries

    def resolve(self, tool: str) -> PolicyEntry:
        return self._entries.get(
            tool,
            PolicyEntry(PolicyStatus.UNKNOWN, reason=f"tool '{tool}' absent from policy table"),
        )

    def require_coverage(self, tools) -> None:
        """Refuse to start a benchmark with an incomplete artifact.

        Runtime lookup itself still fails closed for dynamically introduced tools;
        this preflight prevents a stale table from turning a whole evaluation into
        meaningless over-refusal.
        """
        missing = sorted(set(tools) - set(self._entries))
        if missing:
            raise ValueError(
                f"policy table '{self.source}' is missing {len(missing)} tool(s): {missing}"
            )

    @classmethod
    def guarded(
        cls, policies: Mapping[str, FidelityPolicy], source: str = "handwritten-test"
    ) -> "PolicyTable":
        """Build a guarded-only table for unit tests and migration checks.

        Unknown tools still fail closed; this helper does not recreate the old
        missing-means-non-sensitive behavior.
        """
        return cls(
            {name: PolicyEntry(PolicyStatus.GUARDED, policy) for name, policy in policies.items()},
            source=source,
        )
