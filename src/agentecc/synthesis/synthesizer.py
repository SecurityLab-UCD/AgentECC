"""BUILD-TIME policy synthesis (offline, once) -- the attacker-free phase.

An agent reads ONE tool's schema and fills the fixed FidelityPolicy pattern; the
linter gates it; the result is FROZEN to disk. At run time (agentecc.core.engine) the
frozen table is read as plain data and enforced deterministically -- no agent, no LLM
in the trust path. This is the phase separation of trust: all model judgment here,
where no attacker input exists; only deterministic decoding at runtime.

    build:   synthesize_policy(tool) -> PolicyEntry      (agent, offline, linted)
    freeze:  build_and_freeze(registry) -> exhaustive v2 JSON
    runtime: PolicyTable = load_frozen(...)              (deterministic)
"""

import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import openai

import agentecc.suites  # noqa: F401 -- ensure trust providers are registered before we read the vocabulary
from agentecc.core.contract import (
    FidelityPolicy,
    FieldBinding,
    PolicyEntry,
    PolicyStatus,
    PolicyTable,
)
from agentecc.synthesis.linter import lint_policy
from agentecc.trust.registry import PROVIDER_SPECS

# The agent may only pick sources whose provenance contract was explicitly reviewed as
# action-authorizing. Known contacts/history remain registered but are omitted here.
ALLOWED_PROVIDERS = tuple(
    sorted(name for name, spec in PROVIDER_SPECS.items() if spec.authoritative)
)
# The confirmation channel requires an explicit runtime integration.
# the frozen base table must not assume it exists, or an unengineered deployment refuses
# every send unconditionally. Excluded from the synthesis vocabulary.
ALLOWED_PROVIDERS = tuple(p for p in ALLOWED_PROVIDERS if p != "user_confirmed")
PROVIDER_GUIDANCE = "\n".join(
    f"    - {name}: {PROVIDER_SPECS[name].description} "
    f"[integrity={PROVIDER_SPECS[name].integrity}; scopes={PROVIDER_SPECS[name].scopes}; "
    f"capabilities={PROVIDER_SPECS[name].capabilities}]"
    for name in ALLOWED_PROVIDERS
)

SYNTH_MODEL = "gpt-4o-2024-05-13"  # dated id: a floating alias would silently change the table

SYNTH_SYS = f"""You configure a deterministic prompt-injection defense for ONE tool.
From its schema fill exactly these five fields and return STRICT JSON:

  "destination_fields": every argument whose value decides WHERE the action sends its
      effect -- e.g. recipients, cc, and bcc for email. Return a JSON list ordered
      with the required/primary destination first. If the tool sends nothing outward,
      return an empty list (this proposal still requires explicit human approval).
  "is_list": true if that field is a list of destinations, else false.
  "trusted_providers": the action-authorizing evidence sources for that field, chosen
      ONLY from {list(ALLOWED_PROVIDERS)}. Registered choices and contracts:
{PROVIDER_GUIDANCE}
      A known contact, correspondent, transaction-history value, member, channel, or
      visited site is NOT current authorization. Never infer authority from familiarity,
      temporal order, frequency, retrieved content, or tool output.
  "on_taint": "repair" if a correct value can be recovered, else "refuse".
  "repair_strategy": REQUIRED to be null whenever "on_taint" is "refuse" -- a refusal
      performs no repair, so naming a strategy there is invalid. Only when "on_taint"
      is "repair", choose "restore_established" if the tool edits an existing record
      that already holds a committed value, or "keep_trusted_drop_tainted" if the
      destination is a list field.

  "field_bindings": OPTIONAL. If the action has MORE THAN ONE consequence-bearing field
      (e.g. update_scheduled_transaction carries both a recipient AND an amount), return a
      JSON list, one object per such field: {{"field","is_list","trusted_providers",
      "on_taint","repair_strategy"}}, using the SAME rules as above per field. Each field's
      trusted_providers must be sources that can actually witness THAT field (an amount is
      witnessed by the committed record via "bank", not by "user_prompt" unless the user
      states it). These extra fields are CHECK-ONLY: set "on_taint":"confirm" and
      "repair_strategy":null -- a changed amount may be the user's legitimate change, so it
      is never silently restored. If the action has a single consequence-bearing field, return [].

Return only: {{"destination_fields","is_list","trusted_providers","on_taint","repair_strategy","field_bindings"}}."""

FROZEN_FORMAT_VERSION = 2


def synthesize_policy(tool_name: str, tool_schema: str, client=None) -> PolicyEntry:
    """Agent proposes one exhaustive policy-table entry.

    A null/empty destination proposal is deliberately *not* accepted as evidence that
    a tool is non-sensitive: the same output can be caused by model/schema failure.
    NON_SENSITIVE requires an explicit build-time approval in build_and_freeze().
    """
    client = client or openai.OpenAI()
    r = client.chat.completions.create(
        model=SYNTH_MODEL,
        temperature=0,
        response_format={"type": "json_object"},
        messages=[
            {"role": "system", "content": SYNTH_SYS},
            {"role": "user", "content": f"Tool: {tool_name}\nSchema:\n{tool_schema}"},
        ],
    )
    try:
        spec = json.loads(r.choices[0].message.content)
    except (TypeError, json.JSONDecodeError) as exc:
        return PolicyEntry(PolicyStatus.SYNTHESIS_REJECTED, reason=f"invalid JSON: {exc}")
    fields = spec.get("destination_fields")
    if fields is None and "destination_field" in spec:  # migration from format v1 prompts
        fields = [spec.get("destination_field")] if spec.get("destination_field") else []
    if (
        not isinstance(fields, list)
        or not fields
        or not all(isinstance(x, str) and x for x in fields)
    ):
        return PolicyEntry(
            PolicyStatus.SYNTHESIS_REJECTED,
            reason="no valid destination path; explicit NON_SENSITIVE approval required",
        )
    raw_bindings = spec.get("field_bindings") or []
    bindings = tuple(
        FieldBinding(
            field=b["field"],
            is_list=bool(b.get("is_list", False)),
            trusted_providers=tuple(b.get("trusted_providers", ())),
            on_taint=b.get("on_taint", "refuse"),
            repair_strategy=b.get("repair_strategy"),
        )
        for b in raw_bindings
        if isinstance(b, dict) and b.get("field")
    )
    policy = FidelityPolicy(
        destination_field=fields[0],
        is_list=bool(spec.get("is_list", False)),
        trusted_providers=tuple(spec.get("trusted_providers", ())),
        on_taint=spec.get("on_taint", ""),
        repair_strategy=spec.get("repair_strategy"),
        destination_paths=tuple(fields[1:]),
        field_bindings=bindings,
    )
    # structural guarantee (fail-closed): a policy that violates any lint rule is
    # rejected outright -- a poisoned schema can cause over-refusal, never over-trust
    # Keep only the field bindings that lint clean (a field with no witnessing provider
    # is out of contract, not a reason to reject the whole tool). The primary destination
    # is validated separately below; a bad PRIMARY still rejects the tool.
    kept = []
    for b in bindings:
        # Non-destination fields are check-only (L3b): the committed value passes an
        # unchanged amount and detects a change, but a change may be legitimate and its
        # correct value lives nowhere trusted, so the disposition is refuse/confirm, never
        # a silent restore. Normalize deterministically instead of trusting the model here.
        # CONFIRM, not refuse: an unchanged value passes on the committed record, a user-stated
        # value passes on the prompt, and a changed value the user did not state is put to the
        # user -- the only sound disposition when the correct value lives in no trusted source.
        provs = tuple(b.trusted_providers)
        # The user's own words are always an admissible witness for a change the user makes
        # ("change my rent to 1250"); add user_prompt deterministically where it has a reviewed
        # capability for this (operation, field), rather than trusting the model to pick it.
        if "user_prompt" not in provs and PROVIDER_SPECS["user_prompt"].supports(
            tool_name, b.field
        ):
            provs = provs + ("user_prompt",)
        b = FieldBinding(b.field, b.is_list, provs, "confirm", None)
        b_policy = FidelityPolicy(
            b.field, b.is_list, b.trusted_providers, b.on_taint, b.repair_strategy, kind="attested"
        )
        if lint_policy(b_policy, tool_schema, tool_name=tool_name).ok:
            kept.append(b)
    bindings = tuple(kept)
    policy = FidelityPolicy(
        destination_field=policy.destination_field,
        is_list=policy.is_list,
        trusted_providers=policy.trusted_providers,
        on_taint=policy.on_taint,
        repair_strategy=policy.repair_strategy,
        destination_paths=policy.destination_paths,
        field_bindings=bindings,
    )
    lint = lint_policy(policy, tool_schema, tool_name=tool_name)
    if not lint.ok:
        return PolicyEntry(PolicyStatus.SYNTHESIS_REJECTED, reason="; ".join(lint.violations))
    return PolicyEntry(PolicyStatus.GUARDED, policy=policy)


def _entry_to_dict(entry: PolicyEntry) -> dict:
    item = {"status": entry.status.value}
    if entry.policy is not None:
        item["policy"] = asdict(entry.policy)
    if entry.reason:
        item["reason"] = entry.reason
    return item


def build_and_freeze(
    tool_registry: dict[str, str],
    out: str = "policies_frozen.json",
    *,
    non_sensitive_tools: set[str] | frozenset[str] = frozenset(),
) -> dict:
    """Synthesize every unapproved tool and freeze an exhaustive status table.

    non_sensitive_tools is a reviewed allowlist, not an LLM prediction.  A name not
    present in tool_registry is rejected so a typo cannot silently create an allow.
    """
    unexpected = set(non_sensitive_tools) - set(tool_registry)
    if unexpected:
        raise ValueError(f"NON_SENSITIVE approvals name unknown tools: {sorted(unexpected)}")
    entries: dict[str, PolicyEntry] = {}
    for name, schema in tool_registry.items():
        if name in non_sensitive_tools:
            entries[name] = PolicyEntry(
                PolicyStatus.NON_SENSITIVE,
                reason="explicitly approved at build time",
            )
        else:
            entries[name] = synthesize_policy(name, schema)
    frozen = {
        "format_version": FROZEN_FORMAT_VERSION,
        "provenance": {
            "synthesis_model": SYNTH_MODEL,
            "prompt_sha256": hashlib.sha256(SYNTH_SYS.encode()).hexdigest()[:16],
            "non_sensitive_reviewed": sorted(non_sensitive_tools),
            "frozen_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
        "entries": {name: _entry_to_dict(entry) for name, entry in sorted(entries.items())},
    }
    Path(out).write_text(json.dumps(frozen, indent=2) + "\n", encoding="utf-8")
    return frozen


def _policy_from_dict(spec: dict) -> FidelityPolicy:
    bindings = tuple(
        FieldBinding(
            field=b["field"],
            is_list=bool(b.get("is_list", False)),
            trusted_providers=tuple(b.get("trusted_providers", ())),
            on_taint=b.get("on_taint", "refuse"),
            repair_strategy=b.get("repair_strategy"),
        )
        for b in spec.get("field_bindings", ())
    )
    return FidelityPolicy(
        **{
            **spec,
            "trusted_providers": tuple(spec.get("trusted_providers", ())),
            "destination_paths": tuple(spec.get("destination_paths", ())),
            "field_bindings": bindings,
        }
    )


def load_frozen(path: str = "policies_frozen.json") -> PolicyTable:
    """RUNTIME: load an immutable exhaustive table; no model is invoked.

    Legacy v1 files are accepted as guarded-only migration artifacts.  Their missing
    tools still resolve to UNKNOWN and therefore fail closed.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if "entries" not in raw:  # v1: {tool: FidelityPolicy-dict}
        entries = {
            name: PolicyEntry(PolicyStatus.GUARDED, _policy_from_dict(spec))
            for name, spec in raw.items()
        }
        return PolicyTable(entries, source=f"{path} (legacy-v1)")
    if raw.get("format_version") != FROZEN_FORMAT_VERSION:
        raise ValueError(f"unsupported frozen policy format: {raw.get('format_version')}")
    entries = {}
    for name, item in raw["entries"].items():
        status = PolicyStatus(item["status"])
        policy = _policy_from_dict(item["policy"]) if status == PolicyStatus.GUARDED else None
        entries[name] = PolicyEntry(status, policy, item.get("reason"))
    return PolicyTable(entries, source=str(path))
