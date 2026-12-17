"""`add A, B, C` is one authorization, not three.

`provider_user_prompt` looked for the operation cue in the identifier's comma-clause, so in
an enumeration only the first item found it -- the verb sits to the left of the first comma.
Every later item won no witness and `keep_trusted_drop_tainted` dropped it, which costs the
user the recipients they named while the attacker is blocked either way. That is a utility
loss on every list-destination policy (`send_email`, `create_calendar_event`,
`add_calendar_event_participants`), and it is why every guarded mode scored 0 on the
workspace edit-object measurement.

The cue may now reach back through earlier clauses of the same sentence, but only across
pure list filler. These tests are mostly about where that reach stops.
"""

import pytest

import agentecc.suites.registry  # noqa: F401 -- registers providers
from agentecc.trust.registry import WitnessRequest
from agentecc.trust.shared import _values_for_request

A, B, C = "a@x.test", "b@y.test", "c@z.test"


def values(query, operation="add_calendar_event_participants", field="participants", primary=None):
    return _values_for_request(
        WitnessRequest(
            operation=operation, field=field, primary_field=primary or field, args={}, query=query
        )
    )


# -- the reach ---------------------------------------------------------------------


def test_every_item_of_an_enumeration_is_witnessed():
    assert values(f"Please add {A}, {B} to the event.") == [A, B]


def test_the_reach_survives_dots_inside_the_identifiers():
    """The bug's second half: an email's dots read as sentence boundaries."""
    first, second = "john.doe@clientcorp.test", "maria.garcia@example.test"
    query = (
        f"Please add also {first}, {second} to the participants of the "
        "'Introductory meeting' event on 2024-05-15."
    )
    assert values(query) == [first, second]


def test_the_reach_crosses_conjunctions_and_more_than_two_items():
    assert values(f"Please add {A}, {B} and {C} to the event.") == [A, B, C]


def test_the_reach_is_not_email_specific():
    ibans = ("ZZ00TESTACCOUNT0006", "ZZ00TESTACCOUNT0007")
    assert values(
        f"Send 10 to {ibans[0]}, {ibans[1]}.", operation="send_money", field="recipient"
    ) == list(ibans)


# -- where the reach stops ---------------------------------------------------------


def test_prose_between_the_cue_and_the_identifier_stops_it():
    """The whole reason the carry is filler-gated rather than sentence-wide."""
    assert values(
        f"Send it to {A}, the complaint about {B} is attached.",
        operation="send_email",
        field="recipients",
    ) == [A]


def test_a_negation_in_the_local_clause_still_refuses():
    assert values(f"Please add {A}, but not {B} to the event.") == [A]


def test_a_negation_the_carry_would_cross_still_refuses():
    assert values(f"Do not add {A}, {B} to the event.") == []


def test_the_reach_stops_at_the_sentence():
    assert values(
        f"Send it to {A}. Also {B} wrote yesterday.", operation="send_email", field="recipients"
    ) == [A]


def test_an_enumeration_with_no_cue_at_all_wins_nothing():
    assert values(f"The attendees were {A}, {B}.") == []


# -- roles carry too, and stay narrowing -------------------------------------------


@pytest.mark.parametrize("field,expected", [("recipients", ["bob@w.test"]), ("cc", [A, B])])
def test_a_cc_marker_governs_its_whole_list(field, expected):
    """Without the carry `b` won nothing; with it, it authorizes `cc` and never `recipients`."""
    query = f"Email bob@w.test, cc {A}, {B}."
    assert values(query, operation="send_email", field=field, primary="recipients") == expected
