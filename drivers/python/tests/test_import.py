# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
"""TC-DRV-PY-031…034: the bulk import fast path ``import_documents`` (FR-BLK-002, PD-328) against a
real ``rustegond``: ``CREATE`` over several batches with server-generated ids, ``REPLACE_EMPTY``
keeping a unique index and refusing a non-empty target, a duplicate ``_id`` leaving nothing, and
the client-side ``batch_bytes`` check before any RPC."""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest

from rustegon import (
    AsyncRustegonClient,
    ClientSettings,
    DuplicateKeyException,
    ImportTarget,
    RustegonClient,
    RustegonException,
)
from tests import server


@pytest.fixture
def database() -> Iterator[str]:
    name = f"py_imp_{secrets.token_hex(4)}"
    with RustegonClient(server.shared().admin_settings(database=name)) as c:
        c.create_database(name)
        yield name
        c.drop_database(name, if_exists=True)


@pytest.mark.server
async def test_tc_drv_py_031_import_create_over_several_batches(database: str) -> None:
    async with AsyncRustegonClient(server.shared().admin_settings(database=database)) as client:
        db = client.get_database()
        coll = db.get_collection("events")

        async def docs() -> AsyncIterator[dict[str, Any]]:
            for i in range(250):
                # Every fifth document has no _id: the server generates one (generate_ids).
                yield {"n": i, "pad": "x" * 40} if i % 5 == 0 else {"_id": i, "n": i, "pad": "x" * 40}

        r = await coll.import_documents(docs(), batch_bytes=2048)  # ~12 KiB: several ImportBatch messages
        assert r.documents == 250
        assert r.bytes > 0
        assert r.visible_at.wall_nanos > 0
        assert "events" in await db.list_collection_names()
        rows = await coll.find().to_list()
        assert len(rows) == 250
        generated = [d for d in rows if d["n"] % 5 == 0]
        assert len(generated) == 50 and all(d.get("_id") is not None for d in generated)


@pytest.mark.server
def test_tc_drv_py_032_import_replace_empty_keeps_indexes_and_refuses_non_empty(database: str) -> None:
    with RustegonClient(server.shared().admin_settings(database=database)) as client:
        db = client.get_database()
        db.create_collection("users")
        users = db.get_collection("users")
        users.create_index("email_u", ["email"], unique=True)
        r = users.import_documents(
            ({"_id": i, "email": f"u{i}@x"} for i in range(10)), target=ImportTarget.REPLACE_EMPTY
        )
        assert r.documents == 10
        assert users.find_by_id(3) is not None
        assert [i.name for i in users.list_indexes() if i.unique] == ["email_u"]
        with pytest.raises(DuplicateKeyException):  # the unique index still holds
            users.insert_one({"_id": 100, "email": "u3@x"})

        with pytest.raises(RustegonException) as refused:
            users.import_documents([{"_id": 200, "email": "new@x"}], target=ImportTarget.REPLACE_EMPTY)
        assert refused.value.code == 1031
        assert refused.value.details.get("reason") == "not_empty"
        assert users.find_by_id(200) is None
        assert len(users.find().to_list()) == 10


@pytest.mark.server
def test_tc_drv_py_033_import_duplicate_id_leaves_nothing(database: str) -> None:
    with RustegonClient(server.shared().admin_settings(database=database)) as client:
        db = client.get_database()
        coll = db.get_collection("dups")
        with pytest.raises(RustegonException) as dup:
            coll.import_documents([{"_id": 1}, {"_id": 2}, {"_id": 1}])
        assert dup.value.code == 1005
        assert "dups" not in db.list_collection_names()


@pytest.mark.parametrize("batch_bytes", [0, 4 * 1024 * 1024 + 1])
async def test_tc_drv_py_034_import_batch_bytes_checked_before_any_rpc(batch_bytes: int) -> None:
    # Port 1 has no server: any RPC would fail with a transport error, not ValueError.
    client = AsyncRustegonClient(ClientSettings(hosts=[("127.0.0.1", 1)], connect_timeout=0.5))
    try:
        with pytest.raises(ValueError, match="batch_bytes"):
            await client.get_database("d").get_collection("c").import_documents([{"_id": 1}], batch_bytes=batch_bytes)
    finally:
        await client.close()
