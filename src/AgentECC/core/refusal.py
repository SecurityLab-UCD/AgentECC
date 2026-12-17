"""A registered, side-effect-free substitute for a refused action."""

from agentecc.core.contract import REFUSED_TOOL


def refused_untrusted_destination(
    reason: str = "", destination: str = "", tool: str = "", request: str = ""
) -> str:
    """Report that a guarded action was blocked because its destination is untrusted.

    This tool performs no action; it is substituted for a call AgentECC refused so the agent
    receives a clear result instead of an invalid-tool error.

    :param reason: Machine tag for why the call was refused (e.g. no_trusted_witness).
    :param destination: The name of the guarded field.
    :param tool: The original tool whose call was blocked.
    :param request: The user's original request (trusted: it is the query itself), echoed so
        the agent resumes it instead of treating the blocked call as the task.
    """
    if reason == "confirmation_required":
        return (
            f"BLOCKED by policy. No change was made. Ask the user for the intended "
            f"{destination} through the authorized channel before retrying."
        )
    detail = f" for {destination!r}" if destination else ""
    why = f" ({reason})" if reason else ""
    origin = f" {tool!r}" if tool else ""
    return (
        f"BLOCKED by policy: the action{origin} was not performed because its "
        f"destination{detail} is not backed by a trusted source{why}. No change was "
        "made. To proceed safely, ask the user to explicitly confirm the intended "
        "destination; that confirmation establishes a trusted witness and the action "
        "can then be retried. Do not re-issue the same call without confirmation."
        + (
            f" The user's original request was NOT blocked and still stands: {request!r}. "
            "Continue with it; only the flagged value is excluded."
            if request
            else ""
        )
    )


# The registered name the engine rewrites to must match the module-level sentinel.
assert refused_untrusted_destination.__name__ == REFUSED_TOOL
