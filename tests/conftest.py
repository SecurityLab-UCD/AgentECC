"""Each test starts and ends with an empty authorization context."""

import pytest

from agentecc.trust.confirmed import set_confirmations


@pytest.fixture(autouse=True)
def isolate_confirmations():
    set_confirmations([])
    yield
    set_confirmations([])
