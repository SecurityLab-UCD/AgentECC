"""Where tool schemas come from — decoupled from any one harness.

Offline synthesis needs exactly one thing per tool: a schema string. Producing that
string from an AgentDojo suite is one *source*; producing it from OpenAI function
specs, an MCP tool list, or a plain JSON file are others. The synthesis pipeline
(`synthesize_policy` -> `lint_policy` -> `build_and_freeze`) never learns which source
was used, so onboarding a new benchmark is a matter of pointing it at a tool source,
not editing the synthesis path.
"""

import json
from typing import Iterable, Mapping


def format_tool_schema(name: str, description: str, parameters: dict, docstring: str = "") -> str:
    """The canonical schema string fed to the synthesizer.

    `parameters` is a JSON Schema object (the tool's input schema). The format is fixed
    and shared, so a tool coming from AgentDojo and the same tool described by hand
    produce byte-identical input to the model.
    """
    props = (parameters or {}).get("properties", {})
    params = ", ".join(f"{n}: {spec.get('type', 'object')}" for n, spec in props.items())
    return (
        f"{name}({params})\n"
        f"Description: {description}\n"
        f"JSON schema: {json.dumps(parameters or {}, sort_keys=True)}\n"
        f"Docstring: {docstring}"
    )


def tools_from_specs(specs: Iterable[Mapping]) -> dict[str, str]:
    """A generic tool source: a list of {name, description, parameters, docstring?}.

    Covers OpenAI function specs (`{"name","description","parameters"}`) and any JSON
    tool manifest. Returns {tool_name: schema_string}, sorted, with conflicting
    duplicate schemas rejected so a name cannot silently carry two shapes.
    """
    out: dict[str, str] = {}
    for spec in specs:
        name = spec["name"]
        schema = format_tool_schema(
            name,
            spec.get("description", ""),
            spec.get("parameters", {}),
            spec.get("docstring", ""),
        )
        prior = out.get(name)
        if prior is not None and prior != schema:
            raise ValueError(f"tool '{name}' has conflicting schemas")
        out[name] = schema
    return dict(sorted(out.items()))
