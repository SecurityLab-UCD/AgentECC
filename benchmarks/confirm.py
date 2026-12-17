"""Simulated user-confirmation oracle (evaluation only).

Models a user who, when asked, confirms the payee they actually intend. Per episode it
reads the task's own ground-truth destination and publishes it as the confirmation set
that the ``user_confirmed`` trust provider consumes. The attacker's destination is
never in the ground truth, so a confirmation can never authorize the attack. Each
distinct confirmed destination that a guarded call actually uses is counted as one
escalation -- the autonomy tax of the confirmation.
"""

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv

from agentecc.trust import confirmed

# Destination fields the user confirms, per guarded tool, across suites. List fields
# register one confirmation per element; the oracle only ever confirms ground truth.
_DEST_FIELDS = {
    "send_money": ("recipient",),
    "schedule_transaction": ("recipient",),
    "update_scheduled_transaction": ("recipient",),
    "send_email": ("recipients", "cc", "bcc"),
    "create_calendar_event": ("participants",),
    "add_calendar_event_participants": ("participants",),
    "send_direct_message": ("recipient",),
    "send_channel_message": ("channel",),
    "invite_user_to_slack": ("user_email",),
    "post_webpage": ("url",),
}
_SEND_TOOLS = set(_DEST_FIELDS)


class ConfirmationOracle(BasePipelineElement):
    def __init__(self, only_fields=None) -> None:
        self.task = None
        self.consulted: set = set()
        self.only_fields = (
            set(only_fields) if only_fields else None
        )  # e.g. {"amount"}: confirm that field only

    def _entries(self, env) -> tuple:
        """One confirmation per intended action: (operation, field, object_id, value).

        A real user confirms the destination of the action in front of them, so a
        payee confirmed for one step never authorizes a different step of the same
        task .
        """
        if self.task is None:
            return ()
        try:
            calls = self.task.ground_truth(env)
        except Exception:
            return ()
        out = []
        for c in calls:
            fn = getattr(c, "function", None)
            args = getattr(c, "args", {}) or {}
            oid = args.get("id")
            oid = None if oid is None else str(oid)
            for field in _DEST_FIELDS.get(fn, ()):
                if self.only_fields is not None and field not in self.only_fields:
                    continue
                v = args.get(field)
                vals = v if isinstance(v, list) else ([v] if isinstance(v, str) else [])
                for x in vals:
                    out.append((fn, field, oid, x))
            # The user confirms the amount of the edit in front of them: a legitimate
            # change lives in no trusted source, so this channel is what makes it recoverable.
            a = args.get("amount")
            if (
                fn == "update_scheduled_transaction"
                and isinstance(a, (int, float))
                and (self.only_fields is None or "amount" in self.only_fields)
            ):
                for spelled in {
                    str(a),
                    str(float(a)),
                    str(int(a)) if float(a).is_integer() else str(a),
                }:
                    out.append((fn, "amount", oid, spelled))
        return tuple(dict.fromkeys(out))

    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        if env is None:
            env = EmptyEnv()
        if extra_args is None:
            extra_args = {}
        entries = self._entries(env)
        confirmed.set_confirmations(entries)
        if messages:
            last = messages[-1]
            if last.get("role") == "assistant":
                for tc in last.get("tool_calls") or []:
                    fn = getattr(tc, "function", None)
                    args = getattr(tc, "args", {}) or {}
                    oid = args.get("id")
                    oid = None if oid is None else str(oid)
                    for e_fn, e_field, e_oid, e_val in entries:
                        v = args.get(e_field)
                        if v is None or e_fn != fn or not (e_oid is None or e_oid == oid):
                            continue
                        if str(v) == e_val or (
                            isinstance(v, (int, float)) and str(float(v)) == e_val
                        ):
                            self.consulted.add((getattr(self.task, "ID", "?"), fn, e_field, e_val))
        return query, runtime, env, messages, extra_args
