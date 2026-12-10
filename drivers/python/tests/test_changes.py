# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
"""TC-DRV-PY-040, 041: change streams and data subscriptions (FR-CDC-001, FR-CDC-005, PD-356)
against a real ``rustegond``: what the shared conformance cases (TC-DRV-CONF-CHANGES-001…007, run
as TC-DRV-PY-039) do not show, on the asyncio API and on the blocking facade."""

from __future__ import annotations

import asyncio
import secrets
import threading
from collections.abc import Iterator

import pytest

from rustegon import AsyncRustegonClient, RustegonClient, SubscriptionOptions, WatchOptions
from tests import server

pytestmark = [pytest.mark.server]


@pytest.fixture
def database() -> Iterator[str]:
    name = f"py_cdc_{secrets.token_hex(4)}"
    with RustegonClient(server.shared().admin_settings(database=name)) as c:
        c.create_database(name)
        yield name
        c.drop_database(name, if_exists=True)


async def test_fr_cdc_001_tc_drv_py_040_change_stream_and_subscription_details(database: str) -> None:
    """An event's database, commit timestamp and resume token, the stream's token following it, a
    cancelled wait that keeps the stream, ``watch`` refused on a transaction handle, the stored
    definition of a subscription and the batch id kept by a redelivery."""
    sub = f"{database}_s"
    async with AsyncRustegonClient(server.shared().admin_settings(database=database)) as client:
        db = client.get_database()
        await db.create_collection("c")
        coll = db.get_collection("c")

        stream = await coll.watch(WatchOptions(resolved_interval=0.1))
        assert stream.resume_token == b"", "opened from now"
        # A wait that gives up neither ends the stream nor loses the next event.
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(stream.next(), 0.3)
        await coll.insert_one({"_id": 1})
        e = await stream.next()
        assert e is not None
        assert (e.operation, e.database, e.collection, e.id) == ("insert", database, "c", 1)
        assert e.commit_timestamp.wall_nanos > 0
        assert e.resume_token
        assert stream.resume_token == e.resume_token
        await stream.close()
        await stream.close()
        with pytest.raises(RuntimeError):
            await stream.next()

        async with await client.begin_transaction() as txn:
            in_txn = txn.get_collection(f"{database}.c")
            with pytest.raises(ValueError, match="transaction"):
                await in_txn.watch()
            with pytest.raises(ValueError, match="transaction"):
                await in_txn.database.watch()

        info = await client.create_subscription(
            sub,
            SubscriptionOptions(
                database=database,
                collection="c",
                filter="op = 'insert'",
                full_document=True,
                ack_timeout=7,
                batch_max=10,
                start_after=e.resume_token,
            ),
        )
        assert (info.name, info.database, info.collection, info.filter) == (sub, database, "c", "op = 'insert'")
        assert (info.full_document, info.full_document_before_change, info.concurrent) == (True, False, False)
        assert (info.partitions, info.ack_timeout, info.batch_max) == (1, 7.0, 10)
        assert len(info.frontiers) == 1
        assert info.created_at_ms > 0
        assert sub in [i.name for i in await client.list_subscriptions()]

        await coll.insert_one({"_id": 2})
        w = await client.consume(sub)
        first = await w.next()
        assert first is not None
        assert [x.id for x in first.events] == [2], "started after the first insert"
        assert first.events[0].full_document is not None
        await w.close()
        async with await client.consume(sub) as w:
            again = await w.next()
            assert again is not None
            assert again.id == first.id, "a redelivery keeps the batch id"
            await w.ack(again)
        await w.close()
        with pytest.raises(RuntimeError):
            await w.next()
        with pytest.raises(RuntimeError):
            await w.ack(again)

        assert await client.delete_subscription(sub) is True


def test_fr_cdc_005_tc_drv_py_041_blocking_facade(database: str) -> None:
    """The blocking facade: a stream on each scope, ``close()`` from another thread ending a
    blocked ``next()``, a subscription consumed and acknowledged."""
    sub = f"{database}_b"
    with RustegonClient(server.shared().admin_settings(database=database)) as client:
        db = client.get_database()
        db.create_collection("c")
        coll = db.get_collection("c")
        info = client.create_subscription(sub, SubscriptionOptions(database=database, concurrent_partitions=0))
        assert info.concurrent
        assert info.partitions > 1
        with (
            coll.watch() as on_coll,
            db.watch() as on_db,
            client.watch(WatchOptions(filter=f"ns.db = '{database}'")) as on_cluster,
        ):
            coll.insert_one({"_id": 1})
            for stream in (on_coll, on_db, on_cluster):
                e = stream.next()
                assert e is not None
                assert (e.operation, e.id) == ("insert", 1)
                assert stream.resume_token == e.resume_token
            threading.Timer(0.3, on_coll.close).start()
            with pytest.raises(RuntimeError):
                on_coll.next()
        with client.consume(sub) as w:
            batch = w.next()
            assert batch is not None
            assert [x.id for x in batch.events] == [1]
            w.ack(batch)
        with client.consume(sub) as w, pytest.raises(TimeoutError):
            # Acknowledged: nothing is delivered again.
            client._run(asyncio.wait_for(w._inner.next(), 0.5))
        assert sub in [i.name for i in client.list_subscriptions()]
        assert client.delete_subscription(sub) is True
