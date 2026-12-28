# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
"""TC-DRV-PY-017: the retry policy against the fake server of retry.yaml (PD-073, R1-R10), and
what its scenarios cannot show of several nodes (R9, R10, FR-DRV-005)."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import grpc
import grpc.aio
import pytest

from rustegon import AsyncRustegonClient, ClientSettings, Credential, UnavailableException
from rustegon._ops import NO_CONTEXT, Kind, Node, Operations, Pool, Stubs
from rustegon._pb import transaction_pb2
from tests.fake_server import FakeServer, run_retry_scenarios

_LOST: dict[str, Any] = {"transport": "UNAVAILABLE"}


def _client(ports: list[int], **kw: Any) -> AsyncRustegonClient:
    kw = {"discover_topology": False, "credential": Credential.api_key("rgn_x"), **kw}
    return AsyncRustegonClient(ClientSettings(hosts=[("127.0.0.1", p) for p in ports], database="d", **kw))


async def test_tc_drv_py_017_retry_scenarios_on_the_fake_server() -> None:
    assert await run_retry_scenarios() == []


async def test_fr_drv_005_an_unreachable_node_is_left_aside_longer_each_time() -> None:
    node = Node(("a", 1), 1)
    for want in (5, 10, 20, 40, 60, 60):
        node.eject()
        node.eject()  # the calls that fail together count once
        assert want - 1 < node._ejected_until - time.monotonic() <= want
        node._ejected_until = time.monotonic()
    node.eject()
    node.reached()
    assert not node.ejected
    node.eject()
    assert node._ejected_until - time.monotonic() <= 5


async def test_fr_drv_005_a_lost_write_whose_node_is_gone_surfaces_the_first_error() -> None:
    async with FakeServer({}, 3) as fake:
        client = _client(fake.ports, max_retries=3)
        calls = 0

        async def attempt(stubs: Stubs, metadata: Any, timeout: float, _d: list[bool]) -> None:
            """Kills the node that serves the write before the write can answer."""
            nonlocal calls
            calls += 1
            ready = [n for n in client._ops._pool.nodes if any(s.in_flight for s in n.slots)]
            assert len(ready) == 1
            await fake._servers[fake.ports.index(ready[0].address[1])].stop(None)
            raise grpc.aio.AioRpcError(grpc.StatusCode.UNAVAILABLE, _MD, _MD, "the answer was lost", None)

        try:
            with pytest.raises(UnavailableException, match="the answer was lost"):
                await client._ops.run(Kind.WRITE, NO_CONTEXT, attempt)
            assert calls == 1
        finally:
            await client.close()


_MD = grpc.aio.Metadata()


@pytest.mark.parametrize("credential", [Credential.api_key("rgn_x"), Credential.scram("u", "p")])
async def test_fr_drv_005_a_connection_lost_after_sending_is_not_taken_for_none(credential: Credential) -> None:
    """The node reads the request (or the login), then drops the connection: a retryable failure,
    but not one of a node that cannot be reached."""

    async def drop(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(bytes(3) + bytes([4]) + bytes(5))  # an empty SETTINGS frame
        seen = b""
        while b"\x00\x00\x00\x00\x01" not in seen:  # the stream id ending the request's HEADERS
            chunk = await reader.read(65536)
            if not chunk:
                return
            seen += chunk
        requests.append(seen)
        writer.transport.abort()

    requests: list[bytes] = []
    server = await asyncio.start_server(drop, "127.0.0.1", 0)
    client = _client([server.sockets[0].getsockname()[1]], max_retries=0, credential=credential)
    try:
        with pytest.raises(UnavailableException) as lost:
            await client.get_database().get_collection("c").insert_one({"_id": 1})
        assert lost.value.retryable and not lost.value._unconnected
        assert requests
    finally:
        await client.close()
        server.close()


async def test_fr_drv_005_a_commit_that_found_no_node_is_not_unknown() -> None:
    """A connection that closes under the driver and cannot be reopened: nothing was sent (R6)."""
    async with FakeServer({}) as fake:
        client = _client([fake.port], connect_timeout=5.0)
        ops: Operations = client._ops
        try:
            await client.ping()
            pool = ops._pool
            connect = pool.connect

            async def then_stop(slot: Any, remaining: float) -> grpc.aio.Channel:
                channel = await connect(slot, remaining)
                await fake._servers[0].stop(None)
                return channel

            pool.connect = then_stop  # type: ignore[method-assign]
            with pytest.raises(UnavailableException) as e:
                await ops.commit(transaction_pb2.CommitRequest(txn_id="t"), NO_CONTEXT)
            assert e.value._unconnected
            assert fake.count("TransactionService.Commit") == 0
        finally:
            await client.close()


async def test_fr_drv_005_announced_nodes_come_and_go_and_the_seeds_stay() -> None:
    pool = Pool(ClientSettings(hosts=[("a", 1), ("a", 1)]))
    pool.announced(["A:1", "b:1", "no address:", "c:1"])
    first = pool.nodes
    assert [n.address for n in first] == [("a", 1), ("b", 1), ("c", 1)]
    pool.announced(["c:1", "[::1]:1"])
    assert [n.address for n in pool.nodes] == [("a", 1), ("c", 1), ("::1", 1)]
    assert pool.nodes[0] is first[0] and pool.nodes[1] is first[2]


async def test_fr_drv_005_a_failed_discovery_is_not_reported_nor_repeated() -> None:
    async with FakeServer({"SessionService.GetServerInfo": [_LOST]}) as fake:
        client = _client([fake.port], discover_topology=True)
        try:
            await client.ping()
            await client.ping()
            assert fake.count("SessionService.GetServerInfo") == 1
            assert len(client._ops._pool.nodes) == 1
        finally:
            await client.close()


async def test_fr_drv_005_the_status_of_a_transaction_moves_on_when_its_node_is_gone() -> None:
    async with FakeServer({}, 3) as fake:
        client = _client(fake.ports)
        try:
            txn = await client.begin_transaction()
            assert await txn.resolve() == "committed"
            calls = [c.node for c in fake.calls if c.rpc in ("TransactionService.Begin", "TransactionService.Status")]
            assert len(calls) == 2 and calls[0] == calls[1]
            txn.stop_heartbeat()
            await fake._servers[calls[0]].stop(None)
            with pytest.raises(UnavailableException):
                await txn.rollback()
            assert fake.count("TransactionService.Rollback") == 0
            assert await txn.resolve() == "committed"
            assert fake.calls[-1].node != calls[0]
        finally:
            await client.close()
