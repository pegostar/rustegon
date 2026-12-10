# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
"""TC-DRV-PY-036…038: counters and revisions (FR-CNT-001, FR-REV-002, PD-323): results and retry
classes on the fake server, then the real ``rustegond`` (increment/get/delete, the RGN-1030 class
of a missing document, transactions, revisions list/get/revert and the revision bin)."""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from typing import Any

import pytest

from rustegon import (
    AsyncRustegonClient,
    ClientSettings,
    CounterValue,
    Credential,
    Filter,
    RevertResult,
    RustegonClient,
    RustegonClientException,
    Transaction,
    UnavailableException,
)
from tests import server
from tests.fake_server import FakeServer

_UNAVAILABLE: dict[str, Any] = {"error": {"code": 3002, "retryable": True}}


def _fake_client(port: int, *, retry_writes: bool = True) -> AsyncRustegonClient:
    return AsyncRustegonClient(
        ClientSettings(
            hosts=[("127.0.0.1", port)],
            database="fake",
            credential=Credential.api_key("rgn_fake_key"),
            retry_writes=retry_writes,
            max_retries=1,
        )
    )


async def test_fr_cnt_001_tc_drv_py_036_counters_and_revisions_on_the_fake_server() -> None:
    script: dict[str, list[dict[str, Any]]] = {
        "DocumentService.Counters": [
            {"ok": {"counters": [{"name": "views", "value": "3"}, {"name": "nope"}]}},
            _UNAVAILABLE,
            {"ok": {}},
        ],
        "DocumentService.ListRevisions": [{"ok": {"revisions": [{"_id": 1, "n": 1}, {"_id": 1, "n": 0}]}}],
        "DocumentService.GetRevision": [{"ok": {}}],
        "DocumentService.Revert": [{"ok": {"document": {"_id": 1, "n": 0}, "inserted": True}}],
        "DocumentService.ListDeletedRevisions": [{"ok": {"documents": [{"_id": 2}]}}],
    }
    async with FakeServer(script) as fake:
        client = _fake_client(fake.port)
        try:
            items = client.get_database().get_collection("items")
            c = items.counters(1)
            assert await c.get(["views", "nope"]) == [CounterValue("views", 3), CounterValue("nope", None)]
            # An increment is a write: retried once under one request id (retry.yaml R7).
            await c.increment("views", -2)
            counters = [x for x in fake.calls if x.rpc == "DocumentService.Counters"]
            assert len(counters) == 3 and counters[1].request_id == counters[2].request_id
            assert await items.list_revisions(1, limit=2) == [{"_id": 1, "n": 1}, {"_id": 1, "n": 0}]
            assert await items.get_revision(1, "r1") is None
            assert await items.revert(1, "r0") == RevertResult({"_id": 1, "n": 0}, True)
            assert await items.list_deleted_revisions() == [{"_id": 2}]
            # Argument misuse fails before any I/O.
            for bad in (c.increment("", 1), c.increment("x", True), c.increment("x", 2**63), c.get("views")):
                with pytest.raises(ValueError):
                    await bad
            with pytest.raises(ValueError):
                await items.get_revision(1, "")
            with pytest.raises(ValueError):
                items.counters(None)
            assert fake.count("DocumentService.Counters") == 3
        finally:
            await client.close()
    async with FakeServer({"DocumentService.Counters": [_UNAVAILABLE, {"ok": {}}]}) as fake:
        client = _fake_client(fake.port, retry_writes=False)
        try:
            with pytest.raises(UnavailableException):
                await client.get_database().get_collection("items").counters(1).increment("n")
            assert fake.count("DocumentService.Counters") == 1
        finally:
            await client.close()


@pytest.fixture
def database() -> Iterator[str]:
    name = f"py_cr_{secrets.token_hex(4)}"
    with RustegonClient(server.shared().admin_settings(database=name)) as c:
        c.create_database(name)
        yield name
        c.drop_database(name, if_exists=True)


@pytest.mark.server
def test_fr_cnt_001_tc_drv_py_037_counters_against_the_server(database: str) -> None:
    with RustegonClient(server.shared().admin_settings(database=database)) as client:
        items = client.get_database().get_collection("items")
        items.insert_one({"_id": 1, "k": "a"})
        c = items.counters(1)
        c.increment("views", 5)
        c.increment("views", -2)
        c.increment("likes")
        assert c.get(["views", "nope"]) == [CounterValue("views", 3), CounterValue("nope", None)]
        assert c.get() == [CounterValue("likes", 1), CounterValue("views", 3)]
        c.delete("views")
        assert c.get(["views"]) == [CounterValue("views", None)]
        assert "likes" not in (items.find_by_id(1) or {})  # counters are not document fields
        with pytest.raises(RustegonClientException) as missing:
            items.counters(9).increment("views")
        assert missing.value.code == 1030

        def body(txn: Transaction) -> None:
            t = txn.get_collection(f"{database}.items").counters(1)
            t.increment("likes", 2)
            t.increment("likes", 3)
            assert t.get(["likes"]) == [CounterValue("likes", 6)]

        client.with_transaction(body)
        assert c.get(["likes"]) == [CounterValue("likes", 6)]


@pytest.mark.server
async def test_fr_rev_002_tc_drv_py_038_revisions_against_the_server(database: str) -> None:
    async with AsyncRustegonClient(server.shared().admin_settings(database=database)) as client:
        db = client.get_database()
        items = db.get_collection("items")
        await items.insert_one({"_id": 1, "n": 0})
        await (await db.query("ALTER COLLECTION items SET REVISIONS (ENABLED)")).to_list()
        v0 = await items.find_by_id(1)
        assert v0 is not None
        await items.replace_one(Filter.id(1), {"n": 1})
        await items.replace_one(Filter.id(1), {"n": 2})
        assert [d["n"] for d in await items.list_revisions(1)] == [1, 0]
        assert [d["n"] for d in await items.list_revisions(1, limit=1)] == [1]
        assert (await items.get_revision(1, v0["_rev"]) or {}).get("n") == 0
        reverted = await items.revert(1, v0["_rev"])
        assert (reverted.document["n"], reverted.inserted) == (0, False)
        assert reverted.document["_rev"] != v0["_rev"]
        await items.delete_one(Filter.id(1))
        assert [d["_id"] for d in await items.list_deleted_revisions()] == [1]
        assert (await items.revert(1, v0["_rev"])).inserted is True
        assert await items.list_deleted_revisions() == []
        assert (await items.find_by_id(1) or {}).get("n") == 0
