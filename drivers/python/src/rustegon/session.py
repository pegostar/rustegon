# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
"""Client sessions (python-driver.md §6). R1 sessions are a pass-through of the
``rgn-causality-token``: the session remembers the last token the server returned and sends it on
its later calls; there is no server-side session yet (PD-069, DIVERGENCES.md §1)."""

from __future__ import annotations

from types import TracebackType

__all__ = ["ClientSession"]


def _parse_token(token: str) -> tuple[int, int] | None:
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "1" or not all(p.isdigit() and p.isascii() for p in parts[1:]):
        return None
    return int(parts[1]), int(parts[2])


def newer_token(token: str, current: str | None) -> bool:
    """Whether causality token ``token`` (``1.<wall_ns>.<logical>``) is above ``current`` by
    (wall, logical); a token that does not parse replaces only another that does not."""
    if current is None:
        return True
    a, b = _parse_token(token), _parse_token(current)
    return b is None or (a is not None and a > b)


class ClientSession:
    """A causal-consistency session; use it through ``with_options(session=...)`` handles."""

    def __init__(self, causal_consistency: bool = True) -> None:
        self.causal_consistency = causal_consistency
        self._token: str | None = None
        self._closed = False

    @property
    def causality_token(self) -> str | None:
        """The largest causality token seen (``None`` before the first one)."""
        return self._token

    def observe(self, token: str) -> None:
        """Records a token returned by the server if it is above the kept one (PD-768): an older
        answer arriving last must not move the session back."""
        if newer_token(token, self._token):
            self._token = token

    def ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("the session is closed")

    def close(self) -> None:
        """Ends the session; idempotent."""
        self._closed = True

    def __enter__(self) -> ClientSession:
        return self

    def __exit__(self, t: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None) -> None:
        self.close()

    async def __aenter__(self) -> ClientSession:
        return self

    async def __aexit__(self, t: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None) -> None:
        self.close()
