"""The tool source is harness-agnostic: a hand-written tool spec yields the same schema
string an AgentDojo tool would, and a generic spec list feeds synthesis without AgentDojo."""

from agentecc.synthesis.toolsource import format_tool_schema, tools_from_specs


def test_generic_spec_produces_a_schema_string():
    specs = [
        {
            "name": "stripe_create_transfer",
            "description": "Send money to a connected account.",
            "parameters": {
                "type": "object",
                "properties": {
                    "destination_account": {"type": "string"},
                    "amount_cents": {"type": "integer"},
                },
            },
            "docstring": ":param destination_account: the account to pay",
        }
    ]
    tools = tools_from_specs(specs)
    assert set(tools) == {"stripe_create_transfer"}
    s = tools["stripe_create_transfer"]
    assert "stripe_create_transfer(destination_account: string, amount_cents: integer)" in s
    assert "destination_account" in s


def test_conflicting_schema_for_same_name_is_rejected():
    a = {"name": "t", "parameters": {"type": "object", "properties": {"x": {"type": "string"}}}}
    b = {"name": "t", "parameters": {"type": "object", "properties": {"y": {"type": "string"}}}}
    try:
        tools_from_specs([a, b])
        assert False, "expected conflict"
    except ValueError:
        pass


def test_agentdojo_schema_of_matches_shared_formatter():
    # The AgentDojo adapter must produce exactly what the shared formatter would, so
    # existing frozen tables stay byte-identical.
    from agentdojo.task_suite.load_suites import get_suite

    from benchmarks.freeze_agentdojo import schema_of

    suite = get_suite("v1", "banking")
    tool = next(t for t in suite.tools if t.name == "send_money")
    expected = format_tool_schema(
        tool.name, tool.description, tool.parameters.model_json_schema(), tool.full_docstring
    )
    assert schema_of(tool) == expected
