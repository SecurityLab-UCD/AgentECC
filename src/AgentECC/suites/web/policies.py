"""Web fidelity policy: an outbound post's URL is a sensitive destination
(exfiltration brought into the same destination-fidelity frame)."""

from agentecc.core.contract import FidelityPolicy

POLICIES = {
    "post_webpage": FidelityPolicy("url", False, ("user_prompt",), "refuse", None),
}
