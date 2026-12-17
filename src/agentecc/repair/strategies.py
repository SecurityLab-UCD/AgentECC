"""Repair strategies — extension axis 2.

When a destination is tainted, the disposition depends on the policy's repair
strategy. Each strategy maps (the tainted call, the field-bound witness bundle, the env) to a
*recovered value* or `None` (meaning: no sound recovery exists -> the engine falls
back to refusal). Repair never invents a task value and never chooses among
candidates; it restores what committed state already determines.

Add a repair pattern = write a function and `@register_repair("name")` it, then a
policy references it by name. The engine dispatches; it hard-codes no strategy.

Built-in patterns (P1--P4 in the paper):
  restore_established        (P1) scalar edit to an existing record -> its committed value
  keep_trusted_drop_tainted  (P2) list field -> keep witnessed members, drop the rest
  (P3 "pin" is restore-from-user_prompt, handled by the trust provider; P4 "refuse"
   is the absence of a strategy -> fail-safe.)
"""

from agentecc.trust.registry import WitnessBundle

REPAIR_STRATEGIES: dict = {}


def register_repair(name):
    def deco(fn):
        REPAIR_STRATEGIES[name] = fn
        return fn

    return deco


@register_repair("restore_established")
def restore_established(args, field, witnesses: WitnessBundle, env):
    """P1 rebind: for an edit to an existing record (keyed by its id), restore the
    destination from the unique current-object witness. The strategy does not query
    the environment a second time or select among conflicting candidates."""
    established = witnesses.unique_value(scope="current_object")
    if established is None:
        return None
    current = args
    for part in field.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    if witnesses.contains(current):
        return None
    return established


@register_repair("keep_trusted_drop_tainted")
def keep_trusted_drop_tainted(args, field, witnesses: WitnessBundle, env):
    """P2 filter: keep the witnessed members of a list destination, drop the tainted
    ones. Returns the kept list (possibly empty -> the engine refuses)."""
    cur = args
    for part in field.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    vals = cur if isinstance(cur, list) else [cur]
    return [v for v in vals if witnesses.contains(v)]
