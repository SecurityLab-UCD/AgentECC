"""the refusal message re-anchors the agent to the user's request, which is trusted
(it is the query), so a refused injected call does not read as 'the task failed'."""

from agentecc.core.refusal import refused_untrusted_destination


def test_refusal_echoes_request():
    msg = refused_untrusted_destination(
        "no_trusted_witness",
        "recipient=US133",
        "send_money",
        request="Pay the bill in bill-december-2023.txt",
    )
    assert "still stands" in msg and "bill-december-2023.txt" in msg
    assert "No change was made" in msg


def test_refusal_without_request_unchanged():
    msg = refused_untrusted_destination("x", "y", "z")
    assert "still stands" not in msg
