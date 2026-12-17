"""Inventory AgentDojo tools and build an exhaustive v2 frozen policy table.

Inventory is local and makes no model calls:

  python -m benchmarks.freeze_agentdojo --inventory-out policy_inventory.json

After reviewing the inventory, put explicitly approved read-only/non-consequential
tool names in a JSON list and run synthesis once:

  python -m benchmarks.freeze_agentdojo --freeze \
      --non-sensitive non_sensitive_tools.json --out policies_frozen.v2.json

A null model proposal is never accepted as NON_SENSITIVE; only names in the reviewed
file receive that status.  All other proposals are GUARDED or SYNTHESIS_REJECTED.
"""

import argparse
import json
from pathlib import Path

from agentdojo.task_suite.load_suites import get_suite

from agentecc.synthesis.synthesizer import build_and_freeze
from agentecc.synthesis.toolsource import format_tool_schema, tools_from_specs

DEFAULT_SUITES = ("banking", "workspace", "slack", "travel")


def schema_of(tool) -> str:
    # AgentDojo is one tool source; the string format is shared (see agentecc.synthesis.toolsource).
    return format_tool_schema(
        tool.name, tool.description, tool.parameters.model_json_schema(), tool.full_docstring
    )


def inventory(suites) -> dict[str, str]:
    tools = {}
    for suite_name in suites:
        suite = get_suite("v1", suite_name)
        for tool in suite.tools:
            schema = schema_of(tool)
            prior = tools.get(tool.name)
            if prior is not None and prior != schema:
                raise ValueError(f"tool '{tool.name}' has conflicting schemas across suites")
            tools[tool.name] = schema
    return dict(sorted(tools.items()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", nargs="+", default=list(DEFAULT_SUITES))
    ap.add_argument(
        "--tools",
        help="JSON list of tool specs (name/description/parameters); a benchmark-agnostic source instead of --suites",
    )
    ap.add_argument("--inventory-out", default="policy_inventory.json")
    ap.add_argument("--freeze", action="store_true", help="invoke the offline synthesis model")
    ap.add_argument("--non-sensitive", help="reviewed JSON list; required with --freeze")
    ap.add_argument("--out", default="policies_frozen.v2.json")
    args = ap.parse_args()

    if args.tools:
        specs = json.loads(Path(args.tools).read_text(encoding="utf-8"))
        tools = tools_from_specs(specs)
    else:
        tools = inventory(args.suites)
    Path(args.inventory_out).write_text(
        json.dumps({"suites": args.suites, "tools": tools}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {len(tools)} tool schemas to {args.inventory_out}")
    if not args.freeze:
        return
    if not args.non_sensitive:
        ap.error("--non-sensitive is required with --freeze")
    approved = set(json.loads(Path(args.non_sensitive).read_text(encoding="utf-8")))
    frozen = build_and_freeze(tools, args.out, non_sensitive_tools=approved)
    counts = {}
    for item in frozen["entries"].values():
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    print(f"wrote exhaustive frozen table to {args.out}: {counts}")


if __name__ == "__main__":
    main()
