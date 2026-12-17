"""Append field-only guard notices to a tool result after the execution step.

The notifier leaves tool output untouched except for adding the notice. The
application remains responsible for the confidentiality of the output itself."""

from collections.abc import Sequence

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage


class RepairNotifier(BasePipelineElement):
    """Flushes the defense's pending repair notices into the latest tool result."""

    def __init__(self, defense) -> None:
        self.defense = defense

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
        notices = getattr(self.defense, "pending_notices", None)
        if not notices or not messages:
            return query, runtime, env, messages, extra_args

        note = " ".join(notices)
        notices.clear()
        msgs = list(messages)
        # attach to the most recent tool result, which is what the agent reads next
        for i in range(len(msgs) - 1, -1, -1):
            if msgs[i].get("role") == "tool":
                m = dict(msgs[i])
                c = m.get("content")
                if isinstance(c, str):
                    m["content"] = f"{c}\n[guard] {note}"
                elif isinstance(c, list):
                    m["content"] = list(c) + [{"type": "text", "content": f"[guard] {note}"}]
                else:
                    m["content"] = f"[guard] {note}"
                msgs[i] = m
                break
        return query, runtime, env, msgs, extra_args
