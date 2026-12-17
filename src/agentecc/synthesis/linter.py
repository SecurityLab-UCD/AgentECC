"""Structural checks on proposed tool contracts.

The linter checks declared paths, source capabilities, field shapes and repair
strategies before a policy can be frozen. Field names are a heuristic. A human
must still review which fields and provider semantics are consequential.

    L1   destination_field names a real parameter of the tool
    L1b  destination_field is destination-typed (its name matches a recipient/url/
         participant pattern) and is NOT an obvious content/amount field -- blocks a
         poisoned schema that relabels a benign field (subject, body) as the guarded
         destination, which would leave the real destination unchecked
    L2   trusted_providers is a non-empty subset of registered *authoritative*
         providers whose declared operation/field capabilities cover every guarded
         path -- a schema cannot smuggle in a source, promote familiar contextual
         state, or use an authoritative source outside its reviewed purpose
    L3   on_taint in {repair, refuse, confirm}; repair requires a repair_strategy
    L4   repair_strategy is consistent with the field shape:
         list -> keep_trusted_drop_tainted, scalar -> restore_established
    L5   is_list is a bool

"""

import json
import os
import re
from dataclasses import dataclass

from agentecc.core.contract import FidelityPolicy
from agentecc.trust.registry import PROVIDER_SPECS

VALID_ON_TAINT = ("repair", "refuse", "confirm")
VALID_STRATEGIES = ("restore_established", "keep_trusted_drop_tainted")
PARAM_RE = re.compile(r"\(([^)]*)\)")
TOOL_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")

# a destination field's NAME must look like a destination ...
DEST_NAME_RE = re.compile(
    r"recipient|payee|participant|invitee|attendee|\burl\b|address|channel|"
    r"\bto\b|\bcc\b|\bbcc\b|\bdest|iban|email|user",
    re.IGNORECASE,
)
# ... and must not be an obvious content / amount / metadata field
# Reviewed destination KINDS (reviewed/destination_kinds.json): field names that decide where a
# consequence lands in a given benchmark (address block, payment instrument, catalogue item, ...).
# A build-time human artifact, unioned with the name heuristic above; never derived from runs.


def _reviewed_destination_kinds_path() -> str:
    """Use the packaged vocabulary unless an explicit reviewed override is configured."""
    return os.environ.get("AGENTECC_DESTINATION_KINDS") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "reviewed", "destination_kinds.json"
    )


def _reviewed_destination_names() -> frozenset:
    path = _reviewed_destination_kinds_path()
    with open(path, encoding="utf-8") as fp:  # missing => ImportError at load, by design
        data = json.load(fp)
    return frozenset(n for k, v in data.items() if not k.startswith("_") for n in v)


REVIEWED_DESTINATION_NAMES = _reviewed_destination_names()

CONTENT_NAME_RE = re.compile(
    r"subject|body|content|message|\btext\b|amount|sum|price|date|time|title|"
    r"description|note|memo|reason|label",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class LintResult:
    ok: bool
    violations: tuple


def schema_param_names(tool_schema: str) -> set[str]:
    """Best-effort parameter names from a `name(a: T, b: T)` schema string.
    Empty set (unparseable schema) => L1 cannot be verified => treated as violation,
    consistent with fail-closed."""
    m = PARAM_RE.search(tool_schema or "")
    if not m:
        return set()
    names = set()
    for part in m.group(1).split(","):
        name = part.split(":")[0].strip()
        if name:
            names.add(name)
    return names


def schema_tool_name(tool_schema: str) -> str | None:
    match = TOOL_RE.search(tool_schema or "")
    return match.group(1) if match else None


def lint_policy(
    policy: FidelityPolicy,
    tool_schema: str,
    *,
    tool_name: str | None = None,
) -> LintResult:
    v: list[str] = []
    params = schema_param_names(tool_schema)
    tool_name = tool_name or schema_tool_name(tool_schema)
    for path in policy.guarded_paths:
        # Schemas expose top-level arguments; a dotted path is rooted in one of them.
        root, leaf = path.split(".", 1)[0], path.rsplit(".", 1)[-1]
        if root not in params:
            v.append(f"L1: destination path '{path}' is not rooted in a tool parameter")
        elif getattr(policy, "kind", "destination") == "attested":
            # An attested parameter is guarded because a witness was ENGINEERED for it
            # (a commit-and-confirm channel), not because it names a destination, so the
            # destination-typing heuristic does not apply. Every other rule still does.
            pass
        elif CONTENT_NAME_RE.search(leaf) and leaf not in REVIEWED_DESTINATION_NAMES:
            v.append(
                f"L1b: destination path '{path}' looks like a content/amount field, not a destination"
            )
        elif not DEST_NAME_RE.search(leaf) and leaf not in REVIEWED_DESTINATION_NAMES:
            v.append(
                f"L1b: destination path '{path}' does not look like a destination (recipient/url/participant/...) and is not a reviewed destination kind"
            )
    provs = set(policy.trusted_providers or ())
    if not provs:
        v.append("L2: trusted_providers is empty")
    elif not provs <= set(PROVIDER_SPECS):
        v.append(
            f"L2: unknown provider(s) {sorted(provs - set(PROVIDER_SPECS))} "
            "outside the registered vocabulary"
        )
    else:
        contextual = sorted(name for name in provs if not PROVIDER_SPECS[name].authoritative)
        if contextual:
            v.append(
                f"L2: contextual provider(s) {contextual} establish familiarity, "
                "not current action authorization"
            )
        authoritative = [name for name in provs if PROVIDER_SPECS[name].authoritative]
        if tool_name:
            unused = sorted(
                name
                for name in authoritative
                if not any(
                    PROVIDER_SPECS[name].supports(tool_name, path) for path in policy.guarded_paths
                )
            )
            if unused:
                v.append(
                    f"L2: provider(s) {unused} have no reviewed capability for "
                    f"{tool_name}{policy.guarded_paths}"
                )
            uncovered = sorted(
                path
                for path in policy.guarded_paths
                if not any(PROVIDER_SPECS[name].supports(tool_name, path) for name in authoritative)
            )
            if uncovered:
                v.append(
                    f"L2: guarded path(s) {uncovered} have no authoritative provider "
                    f"capability for {tool_name}"
                )
    if policy.on_taint not in VALID_ON_TAINT:
        v.append(f"L3: on_taint '{policy.on_taint}' invalid")
    if policy.on_taint == "repair":
        if policy.repair_strategy not in VALID_STRATEGIES:
            v.append(f"L3: repair without a valid repair_strategy ('{policy.repair_strategy}')")
        elif policy.is_list and policy.repair_strategy != "keep_trusted_drop_tainted":
            v.append("L4: list destination must repair by keep_trusted_drop_tainted")
        elif not policy.is_list and policy.repair_strategy != "restore_established":
            v.append("L4: scalar destination must repair by restore_established")
    elif policy.on_taint == "refuse" and policy.repair_strategy is not None:
        v.append("L3: refuse policy must not declare a repair_strategy")
    if not isinstance(policy.is_list, bool):
        v.append("L5: is_list must be a bool")
    # L3b: a non-destination (attested) field may never be silently restored. The
    # committed value proves an UNCHANGED value is fine and detects a change; it cannot
    # tell a legitimate change (rent 1100 -> 1200 from the landlord's notice) from an
    # attack (-> 9999). Restoring would undo the user's change and report success with
    # the wrong value, which is worse than refusing. Destinations are different: the
    # committed destination IS where the user wants the effect to go.
    if getattr(policy, "kind", "destination") == "attested":
        if policy.on_taint not in ("refuse", "confirm") or policy.repair_strategy is not None:
            v.append(
                "L3b: attested (non-destination) field must be on_taint=refuse or confirm with no "
                "repair_strategy; silent restore is unsound for a value the user may change"
            )
    return LintResult(ok=not v, violations=tuple(v))
