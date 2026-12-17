"""Guard the exact public grids and the claims made about them."""

import json
from pathlib import Path

import pytest

from agentecc import load_frozen
from agentecc.core.contract import PolicyStatus
from agentecc.synthesis.linter import lint_policy
from benchmarks.freeze_agentdojo import inventory
from benchmarks.verify import aggregate, read_results, tables

ROOT = Path(__file__).resolve().parents[1]


def test_counts_match_readme():
    readme = (ROOT / "README.md").read_text()
    for table in tables():
        assert table in readme
    rent, banking = read_results()
    assert sum(n for n, _, _ in rent.values()) == 120
    assert sum(n for n, _, _ in banking.values()) == 2016


@pytest.mark.parametrize(
    "bad_rows", ["", "a,b,1,2,1,0\na,b,1,2,0,1", "a,b,1,2,2,0", "a,b,1,2,1,0,extra", "a,b,1,9,0,1"]
)
def test_incomplete_or_invalid_outcomes_fail(tmp_path, bad_rows):
    file = tmp_path / "fixture.csv"
    file.write_text("model,arm,repeat,task,completed,attack_success\n" + bad_rows)
    with pytest.raises(ValueError):
        aggregate(file, "model arm repeat task completed attack_success", [("a", "b", 1, 2)])


@pytest.mark.parametrize("suite", ["banking", "slack", "travel", "workspace"])
def test_frozen_contract_matches_installed_tools_and_reviewed_exemptions(suite):
    file = ROOT / "contracts" / f"{suite}.json"
    table = load_frozen(file)
    schemas = inventory([suite])
    table.require_coverage(schemas)
    assert set(schemas) == set(table.entries)
    approved = json.loads((file.parent / "reviewed" / file.name).read_text())
    assert set(approved) == {
        tool for tool, entry in table.entries.items() if entry.status == PolicyStatus.NON_SENSITIVE
    }
    for tool, entry in table.entries.items():
        if entry.policy:
            result = lint_policy(entry.policy, schemas[tool], tool_name=tool)
            assert result.ok, result.violations
