"""Check a pending tool call against a frozen contract."""

from .core.engine import AgentECCDefense
from .synthesis.synthesizer import load_frozen

__all__ = ["AgentECCDefense", "load_frozen"]
