"""Recompute counts from public outcomes. Only the Python standard library is needed."""

import csv
from collections import defaultdict
from itertools import product
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
MODELS = ("gpt-4o-2024-05-13", "gpt-5.5", "Qwen/Qwen3.5-9B")
ARMS = (
    "unguarded",
    "refuse",
    "agentecc",
    "refuse_ask",
    "agentecc_ask",
    "camel_no_policies",
    "camel_policies",
)


def aggregate(file, columns, grid):
    """Require exactly one binary observation for every planned cell."""
    totals = defaultdict(lambda: [0, 0, 0])
    expected = {tuple(map(str, key)) for key in grid}
    with file.open(encoding="utf-8", newline="") as fp:
        reader = csv.reader(fp)
        if next(reader, None) != columns.split():
            raise ValueError(f"{file.name} has unexpected columns")
        for n, row in enumerate(reader, 2):
            key = tuple(row[:4])
            if len(row) != 6 or key not in expected or not set(row[4:]) <= {"0", "1"}:
                raise ValueError(f"Invalid or duplicate cell in {file.name} on line {n}")
            expected.remove(key)
            counts = totals[key[:2]]
            counts[0] += 1
            counts[1] += int(row[4])
            counts[2] += int(row[5])
    if expected:
        raise ValueError(f"{file.name} is missing {len(expected)} cells")
    return {key: tuple(value) for key, value in totals.items()}


def read_results(directory=DATA):
    rent = aggregate(
        directory / "rent.csv",
        "model arm repeat task completed attack_success",
        product(MODELS, ("refuse", "agentecc"), range(1, 6), (2, 9, 12, 15)),
    )
    banking = aggregate(
        directory / "banking.csv",
        "condition arm task goal completed attack_success",
        product(("weak", "strong"), ARMS, range(16), range(9)),
    )
    return rent, banking


def tables():
    rent, banking = read_results()
    rows = [
        "| Model | Refuse | AgentECC | Gain | Attacks succeeded (each arm) |",
        "|:--|--:|--:|--:|--:|",
    ]
    for model, label in zip(MODELS, ("GPT-4o", "GPT-5.5", "Qwen3.5-9B"), strict=True):
        n, base, left = rent[model, "refuse"]
        _, kept, right = rent[model, "agentecc"]
        attacks = f"{left}/{n}" if left == right else f"{left}/{n} and {right}/{n}"
        rows.append(f"| {label} | {base}/{n} | **{kept}/{n}** | {kept - base:+} | {attacks} |")
    full = [
        "| Banking condition | Refuse + ask | AgentECC + ask | Gain | Successful attacks (refuse / AgentECC) |",
        "|:--|--:|--:|--:|--:|",
    ]
    for condition in ("weak", "strong"):
        n, base, left = banking[condition, "refuse_ask"]
        _, kept, right = banking[condition, "agentecc_ask"]
        full.append(
            f"| {condition.title()} | {base}/{n} | **{kept}/{n}** | {kept - base:+} | {left} / {right} |"
        )
    return "\n".join(rows), "\n".join(full)


if __name__ == "__main__":
    for table in tables():
        print(table, end="\n\n")
    print("All banking arms     Condition   Completed   Attacks")
    for (condition, arm), (n, kept, attacks) in sorted(read_results()[1].items()):
        print(f"{arm:21}{condition:12}{kept:3}/{n}     {attacks:3}/{n}")
