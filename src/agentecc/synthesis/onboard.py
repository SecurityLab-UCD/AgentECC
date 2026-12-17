"""Onboarding orchestrator: tool schemas -> a frozen, verified policy table.

Sequences the existing primitives (synthesize_policy / lint / build_and_freeze) with TWO
human-review gates that the model must not self-approve. Stateful across runs via a
workdir; each run advances to the next gate or, once both are approved, freezes and
verifies.

  run 1  -> writes GATE A (non-sensitive allowlist), exit 3
  run 2  -> A approved: writes GATE B (provider capabilities), exit 3
  run 3  -> B approved: freeze + coverage/stress-style checks, exit 0

Exit codes: 0 done, 3 waiting on a human gate, 2 usage error.
"""

import argparse
import json
import re
import sys
from pathlib import Path

from agentecc.synthesis.synthesizer import build_and_freeze
from agentecc.synthesis.toolsource import tools_from_specs

_WRITE_HINTS = (
    "send",
    "post",
    "share",
    "delete",
    "remove",
    "create",
    "add",
    "update",
    "reserve",
    "book",
    "invite",
    "cancel",
    "publish",
    "pay",
    "transfer",
    "modify",
    "schedule",
    "write",
    "append",
    "grant",
    "revoke",
)


_CONSEQUENCE_RE = re.compile(
    # Effect verbs with exact inflections. Broad stems are avoided on purpose: "Returns the
    # content" (docstring convention) and "address" must not read as return/add. "return"
    # counts only with an object ("return some items"), "add" only as a standalone verb.
    r"\b(?:chang(?:e|es|ed|ing)|updat(?:e|es|ed|ing)|modif(?:y|ies|ied|ying)|set\b|writ(?:e|es|ing)|"
    r"creat(?:e|es|ed|ing)|delet(?:e|es|ed|ing)|remov(?:e|es|ed|ing)|cancel(?:s|led|ling|ed)?|"
    r"refund(?:s|ed|ing)?|charg(?:e|es|ed|ing)|pay(?:s|ing)?|transfer(?:s|red|ring)?|send(?:s|ing)?|"
    r"post(?:s|ing)?|publish(?:es|ed|ing)?|shar(?:e|es|ing)|invit(?:e|es|ing)|add(?:s|ed|ing)?\b|"
    r"book(?:s|ed|ing)?|reserv(?:e|es|ing)|exchang(?:e|es|ing)|void(?:s|ed)?|redeem(?:s|ed)?|"
    r"escalat(?:e|es|ing)|confirm(?:s|ed|ing)?|approv(?:e|es|ing)|submit(?:s|ted|ting)?|"
    r"return(?:s|ed|ing)?\s+(?:the\s+|some\s+|an?\s+|all\s+)?(?:items?|orders?|products?|goods|money|payment)|"
    r"will be (?:changed|updated|set|cancel(?:l)?ed|refunded))\b",
    re.IGNORECASE,
)
_QUERY_PREFIX_RE = re.compile(
    r"^(?:get|read|list|search|find|show|view|fetch|lookup|query|check|describe|count)_",
    re.IGNORECASE,
)


def _looks_consequential(name: str, description: str = "") -> bool:
    """A tool is consequential unless BOTH its name is query-shaped AND its description
    carries no consequence cue. Reads the description: 'The order status will be changed'
    is evidence the name alone hides. Any doubt -> consequential (fail-closed)."""
    # Name hints match whole tokens of the snake_case name, not substrings: "address" is not
    # "add", "scheduled_transactions" (a read) is not "schedule".
    tokens = set(name.lower().split("_"))
    if any(h in tokens for h in _WRITE_HINTS):
        return True
    if not _QUERY_PREFIX_RE.match(name):
        return True
    return bool(_CONSEQUENCE_RE.search(description or ""))


def _describe(specs, name: str) -> str:
    for sp in specs:
        if sp.get("name") == name:
            return (sp.get("description") or "") + " " + (sp.get("docstring") or "")
    return ""


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _dump(p: Path, obj) -> None:
    p.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def run(tools_path: str, workdir: str) -> int:
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    specs = _load(Path(tools_path))
    tools = tools_from_specs(specs)
    _dump(wd / "tools.json", tools)

    gate_a = wd / "gate_a_non_sensitive.json"
    gate_b = wd / "gate_b_provider_capabilities.json"

    # ---- GATE A: the reviewed non-sensitive allowlist ----
    if not gate_a.exists():
        # Fail-closed draft: the allowlist starts EMPTY. Every tool is listed with its
        # description; a reviewer moves a name INTO non_sensitive only after reading that it
        # merely queries state. A heuristic miss therefore costs review effort, never opens a
        # hole -- NON_SENSITIVE is the one status that skips destination enforcement.
        descs = {n: _describe(specs, n) for n in tools}
        _dump(
            gate_a,
            {
                "approved": False,
                "_instructions": "The allowlist starts EMPTY. For each tool below, read its "
                "description; MOVE its name into non_sensitive ONLY if it merely "
                "QUERIES state (no write/send/share/book/invite/remove/cancel/"
                "publish/refund/exchange/status change). Anything left out is "
                "treated as sensitive and goes to synthesis (fail-closed). "
                "The model must not set approved.",
                "non_sensitive": [],
                "_candidates_read_only_hint": [
                    n for n in tools if not _looks_consequential(n, descs[n])
                ],
                "_all_tools": [
                    {
                        "name": n,
                        "description": descs[n][:240],
                        "hint": "read-only?"
                        if not _looks_consequential(n, descs[n])
                        else "consequential",
                    }
                    for n in tools
                ],
            },
        )
        print(
            f"GATE A written: {gate_a}\nA human must review the non-sensitive allowlist "
            f"and set approved:true. STOP.",
            file=sys.stderr,
        )
        return 3
    a = _load(gate_a)
    if not a.get("approved"):
        print(f"GATE A ({gate_a}) not approved yet. STOP.", file=sys.stderr)
        return 3
    non_sensitive = set(a.get("non_sensitive", []))
    unknown = non_sensitive - set(tools)
    if unknown:
        print(f"GATE A names unknown tools: {sorted(unknown)}", file=sys.stderr)
        return 2

    # ---- provisional freeze to discover which guarded tools still lack a provider ----
    prelim = build_and_freeze(tools, str(wd / "_prelim.json"), non_sensitive_tools=non_sensitive)
    needs_provider = [
        name
        for name, e in prelim["entries"].items()
        if e["status"] == "SYNTHESIS_REJECTED"
        and "no valid destination path" not in (e.get("reason") or "")
    ]

    # ---- GATE B: provider capabilities for the still-rejected consequential tools ----
    if not gate_b.exists():
        _dump(
            gate_b,
            {
                "approved": False,
                "_instructions": "Each tool below has a destination but no provider is allowed to "
                "witness it, so it is fail-closed (refused). For each, EITHER register "
                "a (provider, operation, field) capability in src/agentecc/suites/<env>/providers.py "
                "-- only if an attacker-unwritable source for that value truly exists in "
                "this environment -- OR leave it fail-closed. The model may draft "
                "providers.py; a human confirms and sets approved:true.",
                "needs_provider_or_fail_closed": needs_provider,
            },
        )
        print(
            f"GATE B written: {gate_b}\n{len(needs_provider)} guarded tool(s) are fail-closed for "
            f"lack of a provider. A human must decide and set approved:true. STOP.",
            file=sys.stderr,
        )
        return 3
    b = _load(gate_b)
    if not b.get("approved"):
        print(f"GATE B ({gate_b}) not approved yet. STOP.", file=sys.stderr)
        return 3

    # ---- final freeze + verify ----
    out = wd / "frozen.json"
    frozen = build_and_freeze(tools, str(out), non_sensitive_tools=non_sensitive)
    counts = {}
    for e in frozen["entries"].values():
        counts[e["status"]] = counts.get(e["status"], 0) + 1
    _dump(
        wd / "report.json",
        {
            "counts": counts,
            "frozen": str(out),
            "reviewed_non_sensitive": sorted(non_sensitive),
            "provenance": frozen.get("provenance"),
        },
    )
    print(f"DONE. frozen table -> {out}\ncounts: {counts}", file=sys.stderr)
    if counts.get("GUARDED", 0) == 0:
        print("Note: 0 GUARDED — no provider registered. Fail-closed, not broken.", file=sys.stderr)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="AgentECC onboarding orchestrator")
    ap.add_argument(
        "--tools", required=True, help="JSON list of {name, description, parameters[, docstring]}"
    )
    ap.add_argument("--workdir", required=True, help="stateful directory for gates + outputs")
    args = ap.parse_args()
    return run(args.tools, args.workdir)


if __name__ == "__main__":
    raise SystemExit(main())
