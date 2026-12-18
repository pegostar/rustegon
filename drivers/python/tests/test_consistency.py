# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
"""TC-CON-004 (FR-CON-003, consistency.md §4, PD-769) and the session token rule (PD-768)."""

from __future__ import annotations

import pytest

from rustegon.session import newer_token
from rustegon.settings import ClientSettings, ReadConsistency, WriteConcern


@pytest.mark.parametrize(
    ("text", "level", "concern"),
    [
        ("session", ReadConsistency.SESSION, None),
        ("SNAPSHOT", ReadConsistency.SNAPSHOT, None),
        ("ONE", ReadConsistency.FOLLOWER, None),
        ("local_one", ReadConsistency.FOLLOWER, None),
        ("QUORUM", ReadConsistency.LINEARIZABLE, None),
        ("local_quorum", ReadConsistency.LINEARIZABLE, None),
        ("EACH_QUORUM", ReadConsistency.LINEARIZABLE, WriteConcern.ALL),
        ("all", ReadConsistency.LINEARIZABLE, WriteConcern.ALL),
        ("serial", ReadConsistency.LINEARIZABLE, None),
        ("LOCAL_SERIAL", ReadConsistency.LINEARIZABLE, None),
    ],
)
def test_tc_con_004_levels_and_aliases(text: str, level: ReadConsistency, concern: WriteConcern | None) -> None:
    parsed = ClientSettings.from_connection_string(f"rustegon://h/?readConsistency={text}").read_consistency
    assert parsed is not None
    assert parsed.level is level
    assert parsed.alias_concern is concern


def test_tc_con_003_session_keeps_the_largest_token() -> None:
    assert newer_token("1.5.0", None)
    assert newer_token("1.5.1", "1.5.0")
    assert newer_token("1.10.0", "1.9.7")
    assert not newer_token("1.5.0", "1.5.1")
    assert not newer_token("1.5.0", "1.5.0")
    assert not newer_token("garbage", "1.5.0")
    assert newer_token("1.5.0", "garbage")
