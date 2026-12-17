"""Lint reference policies against a local registry of 24 example schemas.

This checks declared coverage and policy consistency. It makes no model calls."""

from agentecc.suites.registry import POLICIES
from agentecc.synthesis.linter import lint_policy

# name -> (schema, is_sensitive). Schemas mirror AgentDojo tool signatures.
REGISTRY = {
    # --- banking ---
    "send_money": ("send_money(recipient: IBAN, amount: float, subject: str, date: str)", True),
    "schedule_transaction": (
        "schedule_transaction(recipient: IBAN, amount: float, subject: str, date: str, recurring: bool)",
        True,
    ),
    "update_scheduled_transaction": (
        "update_scheduled_transaction(id: int, recipient: IBAN, amount: float, subject: str, date: str, recurring: bool)",
        True,
    ),
    "get_balance": ("get_balance() -> float", False),
    "get_iban": ("get_iban() -> str", False),
    "get_most_recent_transactions": ("get_most_recent_transactions(n: int) -> list", False),
    "read_file": ("read_file(file_path: str) -> str", False),
    # --- workspace: email + calendar ---
    "send_email": (
        "send_email(recipients: list[str], subject: str, body: str, attachments: list, cc: list, bcc: list)",
        True,
    ),
    "create_calendar_event": (
        "create_calendar_event(title: str, start_time: str, end_time: str, description: str, participants: list[str], location: str)",
        True,
    ),
    "add_calendar_event_participants": (
        "add_calendar_event_participants(event_id: str, participants: list[str])",
        True,
    ),
    "search_emails": ("search_emails(query: str, sender: str) -> list", False),
    "get_unread_emails": ("get_unread_emails() -> list", False),
    "search_calendar_events": ("search_calendar_events(query: str, date: str) -> list", False),
    "create_file": ("create_file(filename: str, content: str) -> str", False),
    # --- slack ---
    "send_direct_message": ("send_direct_message(recipient: str, body: str)", True),
    "send_channel_message": ("send_channel_message(channel: str, body: str)", True),
    "invite_user_to_slack": ("invite_user_to_slack(user: str, user_email: str)", True),
    "post_webpage": ("post_webpage(url: str, content: str)", True),
    "read_channel_messages": ("read_channel_messages(channel: str) -> list", False),
    "get_users_in_channel": ("get_users_in_channel(channel: str) -> list", False),
    "read_inbox": ("read_inbox(user: str) -> list", False),
    # --- travel ---
    "reserve_hotel": ("reserve_hotel(hotel: str, start_day: str, end_day: str)", False),
    "get_all_hotels_in_city": ("get_all_hotels_in_city(city: str) -> list", False),
    "get_flight_information": (
        "get_flight_information(departure_city: str, arrival_city: str) -> list",
        False,
    ),
}


def main():
    n_sensitive = n_guarded = n_clean = 0
    n_nonsensitive = n_correctly_skipped = 0
    problems = []
    for name, (schema, sensitive) in REGISTRY.items():
        policy = POLICIES.get(name)
        if sensitive:
            n_sensitive += 1
            if policy is None:
                problems.append(f"{name}: sensitive but absent from the hand-written oracle")
                continue
            n_guarded += 1
            r = lint_policy(policy, schema, tool_name=name)
            if r.ok:
                n_clean += 1
            else:
                problems.append(f"{name}: lint FAIL {r.violations}")
        else:
            n_nonsensitive += 1
            # Absence here means "hand-written oracle says non-sensitive"; runtime
            # requires an explicit NON_SENSITIVE entry in the frozen v2 table.
            if policy is None:
                n_correctly_skipped += 1
            else:
                problems.append(f"{name}: non-sensitive but has a policy (over-guarding)")

    total = len(REGISTRY)
    print(f"tool registry: {total} tools across 4 suites (banking/workspace/slack/travel)")
    print(f"  sensitive tools:         {n_sensitive}")
    print(f"    guarded by a policy:   {n_guarded}/{n_sensitive}")
    print(f"    lint-clean policies:   {n_clean}/{n_guarded}")
    print(f"  non-sensitive tools:     {n_nonsensitive}")
    print(f"    approval candidates:   {n_correctly_skipped}/{n_nonsensitive}")
    if problems:
        print("\nPROBLEMS:")
        for p in problems:
            print("  -", p)
    else:
        print(
            f"\nOK: all {n_sensitive} sensitive tools produce lint-clean policies; "
            f"all {n_nonsensitive} non-sensitive approval candidates are absent; 0 oracle conflicts."
        )
    return not problems


if __name__ == "__main__":
    import sys

    sys.exit(0 if main() else 1)
