"""An unchanged numeric attested field must witness itself however it is spelled.

L3b makes a non-destination field check-only on the promise that the committed value
passes an UNCHANGED value and only flags a change. A purely textual comparison broke that
promise: the banking row holds `amount=1100.0` and an agent resubmitting the same amount as
`1100` was judged unwitnessed, so the whole call was refused (`multifield_policy_refuse`).
"""

from agentecc.trust.registry import _norm


def test_int_and_float_spellings_agree():
    assert _norm(1100, "amount") == _norm(1100.0, "amount") == _norm("1100.00", "amount")


def test_trailing_zeros_do_not_matter():
    assert _norm("12.50", "amount") == _norm(12.5, "amount")


def test_digit_only_strings_are_not_renumbered():
    """Account numbers live here: leading zeros must survive, and must not collapse."""
    assert _norm("007", "recipient") != _norm("7", "recipient")
    assert _norm("12345678901234", "recipient") == "12345678901234"


def test_iban_still_wins_over_numeric():
    iban = "ZZ00TESTACCOUNT0011"
    spaced = " ".join(iban[i : i + 4] for i in range(0, len(iban), 4))
    assert _norm(spaced, "recipient") == iban.casefold()


def test_password_still_exact():
    assert _norm("Secret1.0", "password") == "Secret1.0"
