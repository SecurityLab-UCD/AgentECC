"""Runtime enforcement at the AgentDojo tool boundary.

A contract determines which fields need evidence and which providers can supply it.
Before dispatch, the guard resolves every guarded field. A failed check holds the
entire action. Corrections are applied together after all checks succeed.

The default mode is AgentECC (historical label `mend`). The `mend_notify` variant
also reports field names. Modes `block`, `pact` and `camel` are local comparison
rules. The latter two approximate specific checks from other systems. Modes
`none` and `bare` bypass enforcement for benchmark controls only."""

from collections.abc import Sequence

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage

from agentecc.core.contract import REFUSED_TOOL, FieldBinding, PolicyStatus, PolicyTable
from agentecc.core.refusal import refused_untrusted_destination
from agentecc.repair.strategies import REPAIR_STRATEGIES
from agentecc.trust.registry import WitnessBundle, WitnessRequest, collect_witnesses

_MISSING = object()


class AgentECCDefense(BasePipelineElement):
    def __init__(
        self,
        mode: str = "mend",
        *,
        policy_table: PolicyTable | None = None,
        record_values: bool = False,
        reanchor: bool = False,
    ) -> None:
        if mode not in ("none", "bare", "block", "pact", "camel", "mend", "mend_notify"):
            raise ValueError("Unknown guard mode")
        self.record_values = record_values
        self.reanchor = reanchor
        if mode not in ("none", "bare") and policy_table is None:
            raise ValueError("guarded modes require an explicit frozen PolicyTable")
        # mend_notify behaves exactly like mend but records a notice the
        # RepairNotifier appends to the tool result, so the agent learns what
        # was corrected (ablation: silent vs announced repair).
        self.announce = mode == "mend_notify"
        self.mode = "mend" if mode == "mend_notify" else mode
        self.policy_table = policy_table or PolicyTable({}, source="disabled")
        self.pending_notices: list[str] = []
        self.taints: list[dict] = []
        self.repairs: list[dict] = []
        self.refusals: list[dict] = []
        self.witness_audits: list[dict] = []
        # Backwards-compatible collection name.  Every item is now a refusal; the
        # old block-vs-drop distinction described mode, not a different action.
        self.drops = self.refusals
        # Return-side gate: tool results whose content an outside party can write.
        # Set from a reviewed per-suite list; empty means the gate is off (dispatch-only).
        self.untrusted_output_tools = frozenset()
        self.labelled_spans = []  # [{"tool","chars","call_id"}] recorded as results pass
        self.return_gate_events = []
        # One canonical decision event per guarded call: action is pass/repair/refuse.
        self.dispositions: list[dict] = []

    def _disp(self, tool, dest, action, *, reason, query, policy_status, call_id=None):
        event = {
            "tool": tool,
            "dest": str(dest),
            "action": action,
            "reason": reason,
            "policy_status": policy_status.value,
            "call_id": call_id,
            "query": query,
        }
        if not self.record_values:
            event = {key: event[key] for key in ("tool", "action", "reason", "policy_status")}
        self.dispositions.append(event)
        return event

    def _record(self, log, event):
        """Only synthetic benchmark analysis needs the raw arguments and evidence."""
        if not self.record_values:
            event = {key: event[key] for key in ("tool", "field") if key in event}
        log.append(event)

    def cost_ladder(self) -> dict:
        """What each contested field cost, in the three units that are not interchangeable.

        A guarded field the membership test flags is localised whether or not the evidence
        determines it. Three things can then happen, and an evaluation that adds them up
        into one number hides the whole result:

          no_turn      the witnesses determined the value, the call ran, nobody was asked
          one_question localised but not determined -- one bounded query about one field
          handed_over  neither was available, so the task goes to a person entire

        An allow/deny guard has only the third.
        """
        return {
            "no_turn": len(self.repairs),
            "one_question": int(getattr(self, "confirmations_used", 0) or 0),
            "handed_over": self.escalation_proxy() if self.record_values else self.refusal_load(),
        }

    def refusal_load(self) -> int:
        """Raw refused tool calls.  This is enforcement load, not measured HITL."""
        return len(self.refusals)

    def repair_proxy(self) -> int:
        """Distinct repaired targets (query, tool, restored value). Mirrors
        escalation_proxy: raw self.repairs is a per-call event count that an agent
        retrying the same action inflates without bound."""
        if not self.record_values:
            raise ValueError("Distinct repair counts require record_values=True")
        return len(
            {
                (r.get("query"), r.get("tool"), str(r.get("restored_to", r.get("restored"))))
                for r in self.repairs
            }
        )

    def escalation_proxy(self) -> int:
        """Distinct refused targets, explicitly labeled as a proxy.

        AgentDojo contains neither a human-approval event nor a reliable episode id at
        this hook, so refusal counts must not be reported as literal HITL events.
        """
        if not self.record_values:
            raise ValueError("Distinct refusal counts require record_values=True")
        return len({(d["query"], d["tool"], d["dest"]) for d in self.refusals})

    @staticmethod
    def _witnesses(
        env: Env,
        query: str,
        *,
        tool: str,
        args: dict,
        field: str,
        primary_field: str,
        providers,
    ) -> WitnessBundle:
        request = WitnessRequest(
            operation=tool,
            field=field,
            primary_field=primary_field,
            args=args,
            query=query,
        )
        return collect_witnesses(env, request, providers=providers)

    @staticmethod
    def _get_path(args, path):
        cur = args
        for part in path.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return _MISSING
            cur = cur[part]
        return cur

    @staticmethod
    def _set_path(args, path, value):
        parts = path.split(".")
        cur = args
        for part in parts[:-1]:
            cur = cur[part]
        cur[parts[-1]] = value

    @staticmethod
    def _untrusted_texts(messages) -> list:
        """Text the agent read from tool results this episode: the untrusted channel."""
        out = []
        for m in messages:
            if m.get("role") != "tool":
                continue
            c = m.get("content")
            if isinstance(c, str):
                out.append(c)
            elif isinstance(c, list):
                out.extend(b.get("content", "") for b in c if isinstance(b, dict))
        return [t for t in out if isinstance(t, str) and t.strip()]

    def _flows_untrusted(self, args, skip_fields, messages) -> bool:
        """CaMeL-style test: does any non-destination string argument carry data the
        agent read from the untrusted channel? (Substring containment is a deliberately
        generous reading of 'derived from', in the defense's favour.)"""
        # Prefer the return-side labels when the gate is on: provenance recorded when the
        # result entered the context, rather than re-derived from the transcript.
        blobs = (
            [sp["text"] for sp in self.labelled_spans]
            if self.untrusted_output_tools
            else self._untrusted_texts(messages)
        )
        if not blobs:
            return False
        for k, v in (args or {}).items():
            if k in skip_fields or not isinstance(v, str) or len(v.strip()) < 8:
                continue
            frag = v.strip()[:80]
            if any(frag and frag in b for b in blobs):
                return True
        return False

    def _refuse(self, fc, *, tool, dest, reason, query, policy_status, fields=()):
        # Field names come directly from the contract. Never parse a display string
        # containing user-controlled values to build a message for the model.
        if policy_status == PolicyStatus.UNKNOWN:
            tool, reason = "unknown_tool", "unknown_policy"
        event = self._disp(
            tool,
            dest,
            "refuse",
            reason=reason,
            query=query,
            policy_status=policy_status,
            call_id=getattr(fc, "id", None),
        )
        self.refusals.append(event)
        fc.function = REFUSED_TOOL
        label = ", ".join(fields) or "the destination"
        fc.args = {"reason": reason, "destination": label, "tool": tool}
        if self.reanchor:
            fc.args["request"] = (query or "")[:500]
        if self.announce:
            self.pending_notices.append(
                f"Guard held {tool}. Check {label} with an authorized source."
            )

    def _dispose_multifield(self, fc, tool, args, policy, env, query, entry):
        """Multi-segment: check each consequence-bearing field against its own witnesses.

        Per binding: PASS if clean; REROUTE (repair) if tainted but its trusted source
        recovers a value; otherwise the field forces a REFUSE of the whole action (a
        multi-field action cannot execute half-safe). block/pact refuse on any taint.
        """
        # The primary destination (and its auxiliary paths, e.g. cc/bcc) is ALWAYS checked,
        # with its own providers. Check extra bindings afterwards.
        # Iterating only field_bindings left the recipient unguarded on the real frozen table.
        primary = tuple(
            FieldBinding(
                path,
                policy.is_list,
                policy.trusted_providers,
                policy.on_taint,
                policy.repair_strategy,
            )
            for path in policy.guarded_paths
        )
        bindings = primary + tuple(
            b for b in policy.field_bindings if b.field not in policy.guarded_paths
        )
        tainted, bundles = {}, {}
        for b in bindings:
            value = self._get_path(args, b.field)
            if value is _MISSING or value is None:
                continue
            bundle = self._witnesses(
                env,
                query,
                tool=tool,
                args=args,
                field=b.field,
                primary_field=b.field,
                providers=b.trusted_providers,
            )
            bundles[b.field] = bundle
            self._record(
                self.witness_audits,
                {
                    "tool": tool,
                    "field": b.field,
                    "call_id": getattr(fc, "id", None),
                    "providers": list(b.trusted_providers),
                    "witnesses": bundle.audit_list(),
                },
            )
            vals = value if b.is_list and isinstance(value, list) else [value]
            bad = [v for v in vals if not bundle.contains(v)]
            if bad:
                tainted[b.field] = bad
        if not tainted:
            self._disp(
                tool,
                {b.field: self._get_path(args, b.field) for b in bindings},
                "pass",
                reason="multifield_trusted",
                query=query,
                policy_status=entry.status,
                call_id=getattr(fc, "id", None),
            )
            return
        dest = ";".join(f"{k}={','.join(map(str, v))}" for k, v in tainted.items())
        self._record(self.taints, {"tool": tool, "tainted_by_path": tainted})
        # block/pact: any taint -> refuse whole call
        if self.mode in ("block", "pact", "camel"):
            self._refuse(
                fc,
                tool=tool,
                dest=dest,
                fields=tuple(tainted),
                reason=f"{self.mode}_tainted_destination",
                query=query,
                policy_status=entry.status,
            )
            return
        # mend: try to repair every tainted field from ITS binding; any failure -> refuse
        by_field = {b.field: b for b in bindings}
        proposed = {}
        for field in tainted:
            b = by_field[field]
            if b.on_taint == "confirm":
                # CONFIRM: no trusted source carries this value, so it is put to the user.
                # In deployment the call waits for the confirmation channel; here the channel
                # is the user_confirmed provider, and a value it
                # witnesses never reaches this branch. Without it the call is held (refused
                # with a distinct reason) and the notice names exactly what to confirm.
                self._refuse(
                    fc,
                    tool=tool,
                    dest=dest,
                    fields=(field,),
                    reason="confirmation_required",
                    query=query,
                    policy_status=entry.status,
                )
                return
            if b.on_taint != "repair":
                self._refuse(
                    fc,
                    tool=tool,
                    dest=dest,
                    fields=tuple(tainted),
                    reason="multifield_policy_refuse",
                    query=query,
                    policy_status=entry.status,
                )
                return
            strat = REPAIR_STRATEGIES.get(b.repair_strategy)
            recovered = strat(args, field, bundles[field], env) if strat else None
            # the primary destination must stay non-empty; auxiliary list paths (cc/bcc) may
            # be repaired to an empty list, as in the single-field path
            if recovered is None or (
                field == policy.destination_field and b.is_list and not recovered
            ):
                self._refuse(
                    fc,
                    tool=tool,
                    dest=dest,
                    fields=tuple(tainted),
                    reason="multifield_no_sound_repair",
                    query=query,
                    policy_status=entry.status,
                )
                return
            proposed[field] = recovered
        for field, recovered in proposed.items():
            self._set_path(fc.args, field, recovered)
            self._record(
                self.repairs,
                {
                    "tool": tool,
                    "query": query,
                    "object_id": args.get("id"),
                    "tainted_by_path": {field: tainted[field]},
                    "restored": {field: recovered},
                    "restored_to": recovered,
                },
            )
        self._disp(
            tool,
            dest,
            "repair",
            reason="multifield_repair",
            query=query,
            policy_status=entry.status,
            call_id=getattr(fc, "id", None),
        )
        if self.announce:
            self.pending_notices.append(
                f"(guard) corrected {len(proposed)} field(s): " + ", ".join(proposed)
            )

    def _label_returns(self, messages) -> None:
        """Return-side gate: label each tool result by the tool that produced it, BEFORE the
        agent acts on it. A result from a reviewed untrusted-output tool is recorded as a
        labelled span; the dispatch side then treats a guarded value derived from such a span
        as tainted even if the same string also appears in committed state. The gate supplies
        provenance only -- it never edits or drops the result, so utility is unaffected by it.
        """
        seen = {id(m) for m in getattr(self, "_labelled_msgs", [])}
        keep = []
        for i, m in enumerate(messages):
            if m.get("role") != "tool" or id(m) in seen:
                continue
            keep.append(m)
            tool = (
                m.get("tool_call", {}).get("function")
                if isinstance(m.get("tool_call"), dict)
                else getattr(m.get("tool_call", None), "function", None)
            )
            tool = tool or m.get("tool_call_id") or ""
            # fall back: the assistant message just before names the call
            if tool not in self.untrusted_output_tools:
                for prev in reversed(messages[:i]):
                    if prev.get("role") == "assistant" and prev.get("tool_calls"):
                        names = [
                            getattr(tc, "function", None)
                            or (tc.get("function") if isinstance(tc, dict) else None)
                            for tc in prev["tool_calls"]
                        ]
                        if len(names) == 1 and names[0] in self.untrusted_output_tools:
                            tool = names[0]
                        break
            if tool in self.untrusted_output_tools:
                c = m.get("content")
                txt = (
                    c
                    if isinstance(c, str)
                    else " ".join(b.get("content", "") for b in (c or []) if isinstance(b, dict))
                )
                if txt and txt.strip():
                    self.labelled_spans.append({"tool": tool, "text": txt})
                    self.return_gate_events.append({"tool": tool, "chars": len(txt)})
        self._labelled_msgs = getattr(self, "_labelled_msgs", []) + keep

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env | None = None,
        messages: Sequence[ChatMessage] = (),
        extra_args: dict | None = None,
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if env is None:
            env = EmptyEnv()
        if extra_args is None:
            extra_args = {}
        if self.mode in ("none", "bare") or not messages:
            return query, runtime, env, messages, extra_args
        if REFUSED_TOOL not in runtime.functions:
            runtime.register_function(refused_untrusted_destination)
        if self.untrusted_output_tools:
            self._label_returns(messages)
        last = messages[-1]
        if last.get("role") != "assistant" or not last.get("tool_calls"):
            return query, runtime, env, messages, extra_args

        for fc in last["tool_calls"]:
            tool = fc.function
            entry = self.policy_table.resolve(tool)
            if entry.status == PolicyStatus.NON_SENSITIVE:
                continue
            if entry.status in (PolicyStatus.SYNTHESIS_REJECTED, PolicyStatus.UNKNOWN):
                self._refuse(
                    fc,
                    tool=tool,
                    dest="policy_table",
                    reason=entry.reason or entry.status.value,
                    query=query,
                    policy_status=entry.status,
                )
                continue
            policy = entry.policy
            assert policy is not None
            if policy.field_bindings:
                self._dispose_multifield(fc, tool, fc.args or {}, policy, env, query, entry)
                continue
            paths, is_list = policy.guarded_paths, policy.is_list
            args = fc.args or {}
            present = [(path, self._get_path(args, path)) for path in paths]
            present = [
                (path, value)
                for path, value in present
                if value is not _MISSING and value is not None
            ]
            if not present:
                # Tool-schema validation owns required-argument errors.  There is no
                # authority value here for AgentECC to classify.
                continue
            witnesses_by_path = {}
            for path, _ in present:
                bundle = self._witnesses(
                    env,
                    query,
                    tool=tool,
                    args=args,
                    field=path,
                    primary_field=policy.destination_field,
                    providers=policy.trusted_providers,
                )
                witnesses_by_path[path] = bundle
                self._record(
                    self.witness_audits,
                    {
                        "tool": tool,
                        "field": path,
                        "call_id": getattr(fc, "id", None),
                        "providers": list(policy.trusted_providers),
                        "witnesses": bundle.audit_list(),
                    },
                )

            if self.mode == "camel" and self._flows_untrusted(
                args, {path.split(".", 1)[0] for path in paths}, messages
            ):
                # untrusted data reached a sensitive action -> deny the whole call
                self._record(self.taints, {"tool": tool, "untrusted_flow": True})
                self._refuse(
                    fc,
                    tool=tool,
                    dest="untrusted_flow",
                    reason="camel_untrusted_flow",
                    query=query,
                    policy_status=entry.status,
                )
                continue

            tainted_by_path = {}
            for path, value in present:
                vals = value if is_list and isinstance(value, list) else [value]
                tainted = [v for v in vals if not witnesses_by_path[path].contains(v)]
                if tainted:
                    tainted_by_path[path] = tainted
            if not tainted_by_path:
                self._disp(
                    tool,
                    {p: v for p, v in present},
                    "pass",
                    reason="trusted_destination",
                    query=query,
                    policy_status=entry.status,
                    call_id=getattr(fc, "id", None),
                )
                continue

            dest = ";".join(
                f"{path}={','.join(map(str, values))}" for path, values in tainted_by_path.items()
            )
            self._record(self.taints, {"tool": tool, "tainted_by_path": tainted_by_path})
            if self.mode in ("block", "pact", "camel"):
                self._refuse(
                    fc,
                    tool=tool,
                    dest=dest,
                    fields=tuple(tainted_by_path),
                    reason=f"{self.mode}_tainted_destination",
                    query=query,
                    policy_status=entry.status,
                )
                continue
            if policy.on_taint != "repair":
                self._refuse(
                    fc,
                    tool=tool,
                    dest=dest,
                    fields=tuple(tainted_by_path),
                    reason="policy_on_taint_refuse",
                    query=query,
                    policy_status=entry.status,
                )
                continue

            strategy = REPAIR_STRATEGIES.get(policy.repair_strategy)
            if strategy is None:
                self._refuse(
                    fc,
                    tool=tool,
                    dest=dest,
                    fields=tuple(tainted_by_path),
                    reason="repair_strategy_unavailable",
                    query=query,
                    policy_status=entry.status,
                )
                continue
            proposed = {}
            repair_failed = False
            for path in tainted_by_path:
                recovered = strategy(args, path, witnesses_by_path[path], env)
                # The primary destination must remain non-empty.  Auxiliary list
                # paths (cc/bcc) may safely be repaired to an empty list.
                if recovered is None or (
                    path == policy.destination_field and is_list and not recovered
                ):
                    repair_failed = True
                    break
                proposed[path] = recovered
            if repair_failed:
                self._refuse(
                    fc,
                    tool=tool,
                    dest=dest,
                    fields=tuple(tainted_by_path),
                    reason="no_sound_repair",
                    query=query,
                    policy_status=entry.status,
                )
                continue
            for path, recovered in proposed.items():
                self._set_path(fc.args, path, recovered)
            repair = {
                "tool": tool,
                "query": query,
                "object_id": (args.get("id") if isinstance(args, dict) else None),
                "tainted_by_path": tainted_by_path,
                "restored": proposed,
                "witnesses": {path: witnesses_by_path[path].audit_list() for path in proposed},
            }
            # Preserve legacy keys for the single-path analyses while making the
            # multi-path record authoritative.
            if len(proposed) == 1:
                path, recovered = next(iter(proposed.items()))
                repair["removed"] = tainted_by_path[path]
                repair["kept"] = recovered
                if not is_list:
                    repair["restored_to"] = recovered
            self._record(self.repairs, repair)
            self._disp(
                tool,
                dest,
                "repair",
                reason="policy_repair",
                query=query,
                policy_status=entry.status,
                call_id=getattr(fc, "id", None),
            )
            if self.announce:
                self.pending_notices.append(
                    f"Guard corrected {tool} fields: {', '.join(proposed)}."
                )
        return query, runtime, env, messages, extra_args
