"""Import each adapter to run its provider registrations and assemble reference policies."""

from agentecc.trust import attested, confirmed, shared

from .banking import policies as banking
from .banking import providers as bank_sources
from .slack import policies as slack
from .slack import providers as slack_sources
from .web import policies as web
from .web import providers as web_sources
from .workspace import policies as workspace
from .workspace import providers as workspace_sources

PROVIDER_MODULES = (
    attested,
    confirmed,
    shared,
    bank_sources,
    slack_sources,
    web_sources,
    workspace_sources,
)
POLICIES = {**banking.POLICIES, **workspace.POLICIES, **slack.POLICIES, **web.POLICIES}
