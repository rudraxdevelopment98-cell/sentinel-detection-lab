import os

import pytest

from lab import kusto


@pytest.fixture(scope="session")
def emulator():
    if not kusto.is_reachable():
        # CI sets REQUIRE_KUSTO so that a broken emulator fails the build instead of skipping the tests.
        if os.environ.get("REQUIRE_KUSTO"):
            pytest.fail("Kusto is not reachable")
        pytest.skip("Kusto is not reachable")
    kusto.create_tables()
