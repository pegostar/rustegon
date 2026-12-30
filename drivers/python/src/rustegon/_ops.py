# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
"""Calls to the server: channels, authentication, request metadata, error mapping and the
retry policy of ``drivers/conformance/retry.yaml`` (python-driver.md §8, PD-073, PD-097):

- R1 a failure is retried only when its ``ErrorDetail.retryable`` (or the transport fallback)
  says so, at most ``max_retries`` times, after a full-jitter backoff (base 10 ms, x2, cap 1 s)
  that is at least the server's ``retry_after_ms``;
- R2 reads when ``retry_reads``, writes when ``retry_writes``; every attempt reuses the first
  attempt's ``rgn-request-id`` so the server deduplicates; nothing inside a transaction;
- R3 a stream that delivered a batch and ``NONE`` calls (GetMore, KillCursor, DDL, transaction
  control, admin) are never retried;
- R4 the caller's own deadline maps to RGN-5006, not retryable;
- R5 RGN-4005 on a session token: one fresh login and one resend, outside the retry budget;
- R8 the timeout is one deadline for the whole operation, attempts and backoff included;
- R9 which node serves a call and a retry, with several endpoints (DEC-066);
- R10 the nodes the cluster announces are used as well (DEC-067).

Concurrency: everything runs on the event loop that first used the client (grpc.aio channels
are bound to it). Handshakes are serialized by an ``asyncio.Lock``; the CPU-bound PBKDF2 of
SCRAM runs in a worker thread so the loop never blocks.
"""

from __future__ import annotations

import asyncio
import contextlib
import enum
import logging
import os
import random
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, TypeVar

import grpc
import grpc.aio

from rustegon import errors
from rustegon._pb import (
    admin_pb2_grpc,
    auth_pb2,
    auth_pb2_grpc,
    change_stream_pb2_grpc,
    common_pb2,
    document_pb2_grpc,
    error_pb2,
    import_pb2_grpc,
    query_pb2,
    query_pb2_grpc,
    schema_pb2_grpc,
    session_pb2,
    session_pb2_grpc,
    transaction_pb2_grpc,
)
from rustegon._scram import ScramClient, ScramError
from rustegon._version import __version__
from rustegon.settings import APIKEY, SCRAM_SHA_256, X509, ClientSettings, ReadConsistency, WriteConcern, parse_host

if TYPE_CHECKING:
    from rustegon.session import ClientSession

_LOG: Final = logging.getLogger("rustegon")
BACKOFF_BASE_MS: Final = 10
BACKOFF_CAP_MS: Final = 1000
DRIVER_NAME: Final = "rustegon-python"
_MAX_MESSAGE: Final = 64 * 1024 * 1024
_LOGOUT_TIMEOUT: Final = 2.0
# Longest wait for the status of a streaming call whose response headers were empty.
_ACCEPT_GRACE: Final = 0.25
# How long a node that cannot be reached is left aside: doubled at each failure in a row (R9).
_EJECT_BASE: Final = 5.0
_EJECT_CAP: Final = 60.0
# Topology discovery (R10): how often, and how long a call may wait for it.
_DISCOVERY_PERIOD: Final = 60.0
_DISCOVERY_TIMEOUT: Final = 5.0
# What gRPC says of a call that found no connection and could not open one: its pick failed, so the
# call never reached a transport. The status of a connection lost under a call is another one
# ("Socket closed", "Stream removed", ...).
_NO_CONNECTION: Final = "failed to connect to all addresses"
# What grpc.aio says of a write on a stream that already ended, in place of the stream's own status.
_WRITE_FAILED: Final = "Internal error from Core"
_STATUS_DETAILS: Final = "grpc-status-details-bin"
_ERROR_DETAIL_TYPE: Final = "/rustegon.v1.ErrorDetail"

T = TypeVar("T")


class Kind(enum.Enum):
    """How an operation may be retried (R2/R3, R7)."""

    READ = "read"
    WRITE = "write"
    NONE = "none"


@dataclass(frozen=True, slots=True)
class OpContext:
    """Per-handle overrides (PD-172): session, timeout, consistency, concern, transaction; and the
    node that holds the transaction or cursor of the call (R9)."""

    txn_id: str | None = None
    session: ClientSession | None = None
    timeout: float | None = None
    read_consistency: ReadConsistency | None = None
    max_staleness: float | None = None
    write_concern: WriteConcern | None = None
    # The only node that can serve the call; with ``elsewhere`` the first one to ask, any other
    # when it cannot be reached.
    node: Node | None = None
    elsewhere: bool = False

    def with_(self, **changes: Any) -> OpContext:
        return replace(self, **changes)


NO_CONTEXT: Final = OpContext()


def uuid7() -> str:
    """A UUIDv7 (48-bit Unix ms timestamp, random rest): the ``rgn-request-id`` of a call."""
    ms = time.time_ns() // 1_000_000
    rand = int.from_bytes(os.urandom(10), "big")
    value = (ms & ((1 << 48) - 1)) << 80 | 0x7 << 76 | (rand >> 68 & 0xFFF) << 64
    value |= 0b10 << 62 | rand & ((1 << 62) - 1)
    return str(uuid.UUID(int=value))


def backoff_ms(n: int, retry_after_ms: int | None = None) -> int:
    """Full-jitter backoff of the n-th retry (1-based): uniform in [0, min(cap, base*2^(n-1))]."""
    ceiling = BACKOFF_CAP_MS if n > 8 else min(BACKOFF_CAP_MS, BACKOFF_BASE_MS << (n - 1))
    wait = random.randint(0, ceiling)  # noqa: S311 - jitter, not cryptography
    return wait if retry_after_ms is None else max(wait, retry_after_ms)


# ------------------------------------------------------------------------- error mapping


def _fields(raw: bytes) -> list[tuple[int, int, Any]]:
    """Minimal protobuf wire decoding: (field, wire type, value) of varint and bytes fields."""
    out: list[tuple[int, int, Any]] = []
    pos = 0

    def varint() -> int:
        nonlocal pos
        result = shift = 0
        while True:
            if pos >= len(raw) or shift > 63:
                raise ValueError("truncated varint")
            b = raw[pos]
            pos += 1
            result |= (b & 0x7F) << shift
            shift += 7
            if b < 0x80:
                return result

    while pos < len(raw):
        tag = varint()
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            out.append((field, wire, varint()))
        elif wire == 2:
            n = varint()
            if pos + n > len(raw):
                raise ValueError("truncated field")
            out.append((field, wire, raw[pos : pos + n]))
            pos += n
        elif wire == 5:
            pos += 4
        elif wire == 1:
            pos += 8
        else:
            raise ValueError("unsupported wire type")
    return out


def error_detail(status_details: bytes | None) -> error_pb2.ErrorDetail | None:
    """The ``ErrorDetail`` packed in a ``google.rpc.Status`` trailer, if present and well formed."""
    if not status_details:
        return None
    try:
        for field, wire, value in _fields(status_details):
            if field != 3 or wire != 2:  # google.rpc.Status.details: repeated Any
                continue
            any_fields = {f: v for f, w, v in _fields(value) if w == 2}
            type_url = bytes(any_fields.get(1, b"")).decode("utf-8", "replace")
            if type_url.endswith(_ERROR_DETAIL_TYPE) and 2 in any_fields:
                return error_pb2.ErrorDetail.FromString(bytes(any_fields[2]))
    except ValueError:
        return None  # malformed trailer: the status code still classifies the failure
    except Exception:  # noqa: BLE001 - protobuf DecodeError has no stable public base
        return None
    return None


def from_detail(message: str, d: error_pb2.ErrorDetail) -> errors.RustegonException:
    """The exception of an ``ErrorDetail``: class by code, flags from the response."""
    e = errors.create(
        message,
        d.code,
        name=d.name,
        retryable=d.retryable,
        committed=d.committed if d.HasField("committed") else None,
        details=dict(d.details),
        trace_id=d.trace_id,
        retry_after_ms=d.retry_after_ms if d.HasField("retry_after_ms") else None,
    )
    e._answered = True
    return e


def map_status(status_name: str, message: str, details: bytes | None) -> errors.RustegonException:
    """The exception of a failed call (status name + optional ``grpc-status-details-bin``)."""
    d = error_detail(details)
    if d is not None:
        return from_detail(message or d.name, d)
    return errors.transport(status_name, message or status_name)


def _trailer(metadata: Any, key: str) -> Any:
    for k, v in metadata or ():
        if k == key:
            return v
    return None


def map_rpc_error(e: grpc.aio.AioRpcError) -> errors.RustegonException:
    details = _trailer(e.trailing_metadata(), _STATUS_DETAILS)
    message = e.details() or ""
    failure = map_status(e.code().name, message, details if isinstance(details, bytes) else None)
    failure._unconnected = not failure._answered and failure.code == 3002 and message.startswith(_NO_CONNECTION)
    return failure


# ------------------------------------------------------------------------- channels


class Slot:
    """One HTTP/2 connection of a node: its channel, opened on first use, and its calls in flight."""

    def __init__(self, node: Node) -> None:
        self.node = node
        self.channel: grpc.aio.Channel | None = None
        self.in_flight = 0


class Node:
    """One endpoint: its ``connections_per_endpoint`` connections and whether it can be reached."""

    def __init__(self, address: tuple[str, int], connections: int) -> None:
        self.address = address
        self.slots = [Slot(self) for _ in range(connections)]
        self._failures = 0  # in a row
        self._ejected_until = 0.0

    @property
    def ejected(self) -> bool:
        return time.monotonic() < self._ejected_until

    def eject(self) -> None:
        """Leaves the node aside for 5 s, doubled at each failure in a row up to 60 s (R9)."""
        if self.ejected:
            return  # the calls in flight when a node dies fail together: they count as one failure
        self._ejected_until = time.monotonic() + min(_EJECT_BASE * 2**self._failures, _EJECT_CAP)
        self._failures += 1

    def reached(self) -> None:
        self._failures = 0
        self._ejected_until = 0.0


class Pool:
    """The nodes the client knows; connections chosen by power of two choices on in-flight calls
    (dotnet-driver.md §3). Used from the client's event loop only, so it needs no lock."""

    def __init__(self, settings: ClientSettings) -> None:
        self._settings = settings
        # The endpoints of the settings first (they always stay), then the discovered ones (R10).
        self.nodes = [Node(h, settings.connections_per_endpoint) for h in dict.fromkeys(settings.hosts)]
        self._seeds = len(self.nodes)
        self._tls: grpc.ChannelCredentials | None = None

    def announced(self, addresses: Iterable[str]) -> None:
        """Makes the discovered nodes those of ``addresses`` that the settings do not list. The
        ones already known keep their connections; one that left is closed when the last
        transaction, cursor or call that uses it lets it go. What is no address is skipped."""
        nodes = {n.address: n for n in self.nodes[: self._seeds]}
        discovered = {n.address: n for n in self.nodes[self._seeds :]}
        for a in addresses:
            with contextlib.suppress(ValueError):
                address = parse_host(a)
                if address not in nodes:
                    nodes[address] = discovered.get(address) or Node(address, self._settings.connections_per_endpoint)
        self.nodes = list(nodes.values())

    def acquire(self, only: Node | None, unreached: list[Node], avoid: Slot | None, *, other_node: bool) -> Slot:
        """A connection of ``only``, else of a node not in ``unreached`` and preferably not left
        aside. ``avoid``, the one that just failed (with ``other_node`` its whole node), is taken
        only when nothing else is left."""
        nodes = [only] if only is not None else self._untried(unreached) or self.nodes
        # With every node left aside the choice is between all of them: one may be back.
        nodes = [n for n in nodes if not n.ejected] or nodes
        if avoid is not None and other_node:
            nodes = [n for n in nodes if n is not avoid.node] or nodes
        slots = [s for n in nodes for s in n.slots]
        slots = [s for s in slots if s is not avoid] or slots
        a, b = random.choice(slots), random.choice(slots)  # noqa: S311 - load balancing, not cryptography
        return b if b.in_flight < a.in_flight else a

    def _untried(self, unreached: list[Node]) -> list[Node]:
        return [n for n in self.nodes if n not in unreached]

    def others(self, unreached: list[Node]) -> bool:
        """Whether a node is left that is not in ``unreached``."""
        return bool(self._untried(unreached))

    def _credentials(self) -> grpc.ChannelCredentials:
        s = self._settings
        cred = s.credential
        cert_file = (cred.certificate_file if cred and cred.certificate_file else None) or s.tls_certificate_file
        key_file = (cred.key_file if cred and cred.key_file else None) or s.tls_key_file
        return grpc.ssl_channel_credentials(
            root_certificates=Path(s.tls_ca_file).read_bytes() if s.tls_ca_file else None,
            private_key=Path(key_file).read_bytes() if key_file else None,
            certificate_chain=Path(cert_file).read_bytes() if cert_file else None,
        )

    def _open(self, host: str, port: int) -> grpc.aio.Channel:
        s = self._settings
        user_agent = f"{DRIVER_NAME}/{__version__}"
        if s.application_name:
            user_agent += f" ({s.application_name})"
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        options: list[tuple[str, Any]] = [
            ("grpc.primary_user_agent", user_agent),
            ("grpc.keepalive_time_ms", 30_000),
            ("grpc.max_receive_message_length", _MAX_MESSAGE),
            ("grpc.max_send_message_length", _MAX_MESSAGE),
            # One connection per channel: the pool, not gRPC, spreads the load.
            ("grpc.use_local_subchannel_pool", 1),
        ]
        if s.tls_server_name:
            options.append(("grpc.ssl_target_name_override", s.tls_server_name))
        if not s.tls:
            return grpc.aio.insecure_channel(target, options)
        if self._tls is None:
            self._tls = self._credentials()
        return grpc.aio.secure_channel(target, self._tls, options)

    async def connect(self, slot: Slot, remaining: float) -> grpc.aio.Channel:
        """The channel of ``slot``, connected within ``connect_timeout`` (PD-081), else RGN-3002
        marked ``_unconnected``.

        A single node gets the whole ``connect_timeout``, during which gRPC tries again: there is
        nowhere else to go and it may be restarting. With several nodes the first refusal ends the
        wait, and so does the operation's deadline (``remaining`` seconds)."""
        several = len(self.nodes) > 1
        timeout = self._settings.connect_timeout
        limit = min(timeout, remaining) if several else timeout
        refused = grpc.ChannelConnectivity.TRANSIENT_FAILURE
        ch = slot.channel
        if ch is None or (several and ch.get_state() is refused):
            # A channel that failed stays so until gRPC's own backoff (up to 2 min) lets it try
            # again; a new one tries now. No call can be alive on the old one.
            ch = slot.channel = self._open(*slot.node.address)
        state = ch.get_state(try_to_connect=True)
        if state is grpc.ChannelConnectivity.READY:
            return ch
        try:
            async with asyncio.timeout(limit):
                while state is not grpc.ChannelConnectivity.READY:
                    if several and state is refused:
                        raise _unconnected(f"cannot connect to {slot.node.address}")
                    await ch.wait_for_state_change(state)
                    state = ch.get_state(try_to_connect=True)
        except TimeoutError:
            if limit < timeout:
                raise errors.local(5006, "the operation timeout passed") from None
            raise _unconnected(f"no connection within the connect timeout ({timeout} s)") from None
        return ch

    def connected(self) -> grpc.aio.Channel | None:
        """A channel for a best-effort call outside ``Operations.run`` (logout)."""
        channels = [s.channel for n in self.nodes for s in n.slots if s.channel is not None]
        ready = (ch for ch in channels if ch.get_state() is grpc.ChannelConnectivity.READY)
        return next(ready, channels[0] if channels else None)

    async def close(self) -> None:
        for slot in (s for n in self.nodes for s in n.slots):
            if slot.channel is not None:
                await slot.channel.close(None)
                slot.channel = None


def _unconnected(message: str) -> errors.RustegonException:
    e = errors.local(3002, message)
    e._unconnected = True
    return e


def _may_have_been_applied(e: errors.RustegonException) -> bool:
    """Whether a write that was sent and failed with ``e`` may still have been applied (R9): the
    answer was lost, or the server itself does not know. RGN-3002 with the reason ``not_run``
    surely did not run (DEC-076)."""
    if e._unconnected or (e._answered and e.code == 3002 and e.details.get("reason") == "not_run"):
        return False
    return not e._answered or e.code in (3002, 2006)


# ------------------------------------------------------------------------- authentication


class _Auth:
    """Obtains and caches the ``authorization`` value (protocol.md §8): SCRAM-SHA-256 and X.509
    run ``Authenticate`` once and use ``Bearer <session token>``; an API key is sent as is."""

    def __init__(self, settings: ClientSettings) -> None:
        self._settings = settings
        self._credential = settings.credential
        self._lock: asyncio.Lock | None = None
        self.authorization: str | None = None
        self.password_change_required = False

    @property
    def uses_session(self) -> bool:
        return self._credential is not None and self._credential.mechanism != APIKEY

    @property
    def mechanism(self) -> str | None:
        return self._credential.mechanism if self._credential else None

    def invalidate(self, failed: str | None) -> None:
        if failed is not None and failed == self.authorization:
            self.authorization = None

    def password_changed(self, new_password: str) -> None:
        if self._credential is not None:
            self._credential = replace(self._credential, secret=new_password)
        self.authorization = None
        self.password_change_required = False

    async def get(self, channel: grpc.aio.Channel, timeout: float, password_change_call: bool) -> str | None:
        value = self.authorization
        if value is None and self._credential is not None:
            if self._lock is None:
                self._lock = asyncio.Lock()
            async with self._lock:
                value = self.authorization
                if value is None:
                    value = await self._authenticate(channel, timeout)
                    self.authorization = value
        if self.password_change_required and not password_change_call and not self._settings.allow_password_change_only:
            raise errors.PasswordChangeRequiredException(
                "the password must be changed before any other operation",
                code=4002,
                name="PermissionDenied",
                details={"reason": "must_change_password"},
            )
        return value

    async def _authenticate(self, channel: grpc.aio.Channel, timeout: float) -> str:
        cred = self._credential
        if cred is None:  # pragma: no cover - guarded by the caller
            raise RuntimeError("no credential")
        if cred.mechanism == APIKEY:
            return f"ApiKey {cred.secret}"
        stub = auth_pb2_grpc.AuthServiceStub(channel)
        info = auth_pb2.ClientInfo(
            driver_name=DRIVER_NAME, driver_version=__version__, application=self._settings.application_name or ""
        )
        # A bidirectional stream driven with write()/read(): no request iterator.
        call = stub.Authenticate(timeout=timeout)  # type: ignore[call-arg]
        try:
            if cred.mechanism == X509:
                await call.write(auth_pb2.AuthenticateRequest(mechanism=auth_pb2.AUTH_MECHANISM_X509, client_info=info))
                success = await self._success(call)
            elif cred.mechanism == SCRAM_SHA_256:
                if cred.secret is None:
                    raise ValueError("the SCRAM credential has no password")
                scram = await asyncio.to_thread(ScramClient, cred.user or "", cred.secret)
                await call.write(
                    auth_pb2.AuthenticateRequest(
                        mechanism=auth_pb2.AUTH_MECHANISM_SCRAM_SHA_256,
                        payload=scram.client_first().encode(),
                        client_info=info,
                    )
                )
                challenge = await self._read(call)
                if challenge.WhichOneof("step") != "challenge":
                    raise _failed("no SCRAM challenge")
                final = await asyncio.to_thread(scram.client_final, challenge.challenge.decode("utf-8"))
                await call.write(auth_pb2.AuthenticateRequest(payload=final.encode()))
                success = await self._success(call)
                scram.verify_server_final(success.server_final.decode("utf-8"))
            else:  # pragma: no cover - mechanisms are validated by the settings
                raise ValueError(f"unknown mechanism {cred.mechanism}")
            await call.done_writing()
        except ScramError as e:
            call.cancel()
            raise _failed(str(e)) from e
        except grpc.aio.AioRpcError as e:
            if e.code() is grpc.StatusCode.INTERNAL and e.details() == _WRITE_FAILED:
                raise errors.transport("UNAVAILABLE", "the connection was lost during the login") from None
            raise map_rpc_error(e) from None
        except BaseException:
            call.cancel()
            raise
        self.password_change_required = success.must_change_password
        _LOG.debug("authenticated (password change required: %s)", success.must_change_password)
        return f"Bearer {success.session_token}"

    @staticmethod
    async def _read(call: Any) -> auth_pb2.AuthenticateResponse:
        r = await call.read()
        if r is grpc.aio.EOF:  # type: ignore[attr-defined]
            raise _failed("the server ended the authentication stream early")
        if not isinstance(r, auth_pb2.AuthenticateResponse):  # pragma: no cover - typed stream
            raise _failed("unexpected authentication message")
        return r

    async def _success(self, call: Any) -> auth_pb2.AuthSuccess:
        r = await self._read(call)
        if r.WhichOneof("step") != "success":
            raise _failed("no authentication success")
        return r.success


def _failed(reason: str) -> errors.RustegonException:
    return errors.create(f"authentication failed ({reason})", 4001, name="Unauthenticated")


# ------------------------------------------------------------------------- operations


class Stubs:
    """The service stubs of one channel."""

    def __init__(self, channel: grpc.aio.Channel) -> None:
        self.document = document_pb2_grpc.DocumentServiceStub(channel)
        self.query = query_pb2_grpc.QueryServiceStub(channel)
        self.schema = schema_pb2_grpc.SchemaServiceStub(channel)
        self.session = session_pb2_grpc.SessionServiceStub(channel)
        self.transaction = transaction_pb2_grpc.TransactionServiceStub(channel)
        self.admin = admin_pb2_grpc.AdminServiceStub(channel)
        self.auth = auth_pb2_grpc.AuthServiceStub(channel)
        self.import_ = import_pb2_grpc.ImportServiceStub(channel)
        self.change = change_stream_pb2_grpc.ChangeStreamServiceStub(channel)


Attempt = Callable[[Stubs, list[tuple[str, str]], float, list[bool]], Awaitable[T]]


class Operations:
    """Runs the client's calls (one instance per client)."""

    def __init__(self, settings: ClientSettings) -> None:
        self.settings = settings
        self._pool = Pool(settings)
        self._discovering = False
        self._next_discovery = 0.0
        self.auth = _Auth(settings)
        self.closed = False

    def ensure_open(self) -> None:
        if self.closed:
            raise RuntimeError("the client is closed")

    async def unary(self, call: Callable[[Stubs], Any], request: Any, kind: Kind, ctx: OpContext) -> Any:
        """A unary call: ``call(stubs)`` selects the stub method, e.g. ``lambda s: s.document.Get``."""
        return (await self.unary_located(call, request, kind, ctx))[0]

    async def unary_located(
        self, call: Callable[[Stubs], Any], request: Any, kind: Kind, ctx: OpContext
    ) -> tuple[Any, Node]:
        """``unary``, also returning the node that answered: what it opened lives there (R9)."""

        async def attempt(stubs: Stubs, metadata: list[tuple[str, str]], timeout: float, _d: list[bool]) -> Any:
            return await self._observe(call(stubs)(request, metadata=metadata, timeout=timeout), ctx)

        return await self.run(kind, ctx, attempt)

    async def password_change(self, call: Callable[[Stubs], Any], request: Any) -> Any:
        """``AdminService.ChangePassword``: allowed while a password change is pending (PD-076)."""

        async def attempt(stubs: Stubs, metadata: list[tuple[str, str]], timeout: float, _d: list[bool]) -> Any:
            return await call(stubs)(request, metadata=metadata, timeout=timeout)

        # Without the discovery of ``run``: until the caller records the new password, a login
        # would use the old one.
        return (await self._run(Kind.NONE, NO_CONTEXT, attempt, password_change_call=True))[0]

    async def commit(self, request: Any, ctx: OpContext) -> Any:
        """``TransactionService.Commit`` (never retried alone). A failure without ``ErrorDetail``
        after the request reached the transport may hide a commit that took effect, exactly like a
        coordinator dying before its ack: it is reported as RGN-2006 and resolved with ``Status``,
        never by re-running (PD-122, transaction-management.md §7)."""

        async def attempt(stubs: Stubs, metadata: list[tuple[str, str]], timeout: float, _d: list[bool]) -> Any:
            try:
                return await stubs.transaction.Commit(request, metadata=metadata, timeout=timeout)
            except grpc.aio.AioRpcError as e:
                failure = map_rpc_error(e)
                if failure._answered or failure._unconnected:
                    raise
                raise errors.local(
                    2006, f"commit failed in transport ({e.code().name}); its outcome is unknown"
                ) from None

        return (await self.run(Kind.NONE, ctx, attempt))[0]

    async def client_stream(
        self, call: Callable[[Stubs], Any], send: Callable[[Any], Awaitable[None]], ctx: OpContext
    ) -> Any:
        """A client-streaming call driven with ``write()``/``done_writing()`` by ``send``, which
        consumes its input: never retried and never resent after a re-login (FR-BLK-002). An
        exception of ``send`` (e.g. a document the codec refuses) cancels the call."""
        sent = [False]

        async def attempt(stubs: Stubs, metadata: list[tuple[str, str]], timeout: float, delivered: list[bool]) -> Any:
            if sent[0]:  # R5 would resend: the input is already consumed
                raise errors.local(4005, "the session expired during a streaming call; run it again")
            sent[0] = delivered[0] = True
            stream = call(stubs)(metadata=metadata, timeout=timeout)
            try:
                await send(stream)
            except grpc.aio.AioRpcError:
                # A write racing the server's early status (e.g. RGN-1031 on the header) fails with
                # a bare INTERNAL "Internal error from Core"; the call's own status is the real one.
                pass
            except BaseException:
                stream.cancel()
                raise
            return await self._observe(stream, ctx)

        return (await self.run(Kind.NONE, ctx, attempt))[0]

    async def open_stream(self, call: Callable[[Stubs], Any], request: Any, kind: Kind, *, bidi: bool = False) -> Any:
        """Starts a long-lived streaming call (change streams, subscription consumers) with the
        usual metadata and no deadline, and returns it once the server accepted it; a refusal
        raises like any failed call (and is retried per ``kind``). ``bidi``: ``request`` is the
        first message of the request stream, which stays open."""

        async def attempt(stubs: Stubs, metadata: list[tuple[str, str]], _timeout: float, _d: list[bool]) -> Any:
            if bidi:
                stream = call(stubs)(metadata=metadata)
                # A write racing an early refusal fails with a bare INTERNAL; the call's own
                # status, raised below, is the real one.
                with contextlib.suppress(grpc.aio.AioRpcError):
                    await stream.write(request)
            else:
                stream = call(stubs)(request, metadata=metadata)
            try:
                # Headers mean the server accepted the call. A refusal has none (Trailers-Only)
                # and its status follows at once; a server that sends no headers costs the grace.
                if not await stream.initial_metadata():
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(stream.code(), _ACCEPT_GRACE)
                if stream.done() and await stream.code() != grpc.StatusCode.OK:
                    await stream.read()  # raises the status of the refused call
            except BaseException:
                stream.cancel()
                raise
            return stream

        return (await self.run(kind, NO_CONTEXT, attempt))[0]

    async def execute(
        self, request: query_pb2.ExecuteRequest, kind: Kind, ctx: OpContext
    ) -> tuple[list[query_pb2.ResultBatch], Node]:
        """``QueryService.Execute`` read to the end of the stream (one batch; the rest by GetMore),
        and the node that has the rest."""

        async def attempt(
            stubs: Stubs, metadata: list[tuple[str, str]], timeout: float, delivered: list[bool]
        ) -> list[query_pb2.ResultBatch]:
            batches: list[query_pb2.ResultBatch] = []
            call = stubs.query.Execute(request, metadata=metadata, timeout=timeout)
            stream: AsyncIterator[query_pb2.ExecuteResponse] = call.__aiter__()
            async for response in stream:
                batches.append(response.batch)
                delivered[0] = True
            await self._causality(call, ctx)
            return batches

        return await self.run(kind, ctx, attempt)

    async def _observe(self, call: Any, ctx: OpContext) -> Any:
        response = await call
        await self._causality(call, ctx)
        return response

    @staticmethod
    async def _causality(call: Any, ctx: OpContext) -> None:
        """Sessions echo the last ``rgn-causality-token`` seen in headers or trailers (PD-069)."""
        session = ctx.session
        if session is None or not session.causal_consistency:
            return
        for md in (await call.initial_metadata(), await call.trailing_metadata()):
            token = _trailer(md, "rgn-causality-token")
            if isinstance(token, str) and token:
                session.observe(token)

    async def run(self, kind: Kind, ctx: OpContext, attempt: Attempt[T]) -> tuple[T, Node]:
        """Runs one operation with the retry policy; also returns the node that answered."""
        result = await self._run(kind, ctx, attempt)
        if self.settings.discover_topology:
            await self._discover()
        return result

    async def _discover(self) -> None:
        """Asks a node for the addresses the cluster announces, when it is time to (R10). Not a
        background task: the client would need one that outlives its calls, for one short call a
        minute."""
        if self._discovering or time.monotonic() < self._next_discovery:
            return

        async def attempt(stubs: Stubs, metadata: list[tuple[str, str]], timeout: float, _d: list[bool]) -> Any:
            return await stubs.session.GetServerInfo(
                session_pb2.GetServerInfoRequest(), metadata=metadata, timeout=timeout
            )

        self._discovering = True
        try:
            async with asyncio.timeout(_DISCOVERY_TIMEOUT):
                info, _ = await self._run(Kind.NONE, OpContext(timeout=_DISCOVERY_TIMEOUT), attempt)
            if info.node_addresses:
                self._pool.announced(info.node_addresses)
        except Exception as e:  # noqa: BLE001 - the caller's operation succeeded, whatever happens here
            _LOG.debug("topology discovery failed: %s", e)
        finally:
            self._discovering = False
        self._next_discovery = time.monotonic() + _DISCOVERY_PERIOD

    async def _run(
        self, kind: Kind, ctx: OpContext, attempt: Attempt[T], *, password_change_call: bool = False
    ) -> tuple[T, Node]:
        self.ensure_open()
        if ctx.session is not None:
            ctx.session.ensure_open()
        request_id = uuid7()
        timeout = ctx.timeout if ctx.timeout is not None else self.settings.operation_timeout
        deadline = time.monotonic() + timeout  # R8: one deadline for every attempt and backoff
        reauthenticated = False
        retries = 0
        only = ctx.node
        unreached: list[Node] = []  # could not be reached and not tried again yet (R9)
        # The failure of a write that may have been applied: only its node can tell (R9).
        unknown: errors.RustegonException | None = None
        last: Slot | None = None
        other_node = False  # whether a retry prefers another node to that of ``last``
        while True:
            delivered = [False]
            authorization: str | None = None
            sent = False
            slot = last = self._pool.acquire(only, unreached, last, other_node=other_node)
            node = slot.node
            slot.in_flight += 1
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise errors.local(5006, "the operation timeout passed")
                channel = await self._pool.connect(slot, remaining)
                authorization = await self.auth.get(channel, remaining, password_change_call)
                metadata = [("rgn-request-id", request_id)]
                if authorization is not None:
                    metadata.append(("authorization", authorization))
                if ctx.session is not None and ctx.session.causal_consistency and ctx.session.causality_token:
                    metadata.append(("rgn-causality-token", ctx.session.causality_token))
                sent = True
                result = await attempt(Stubs(channel), metadata, max(deadline - time.monotonic(), 0.001), delivered)
                node.reached()
                return result, node
            except grpc.aio.AioRpcError as e:
                failure = map_rpc_error(e)
            except errors.PasswordChangeRequiredException:
                raise
            except errors.RustegonException as e:
                failure = e  # no connection or a failed handshake: classified like any failure
            finally:
                slot.in_flight -= 1
            if failure._unconnected and not delivered[0]:
                node.eject()
                if unknown is not None and len(self._pool.nodes) > 1:
                    raise unknown  # the only node that knew whether the write was applied is gone
                unreached.append(node)
                movable = ctx.node is None or ctx.elsewhere
                if movable and self._pool.others(unreached) and time.monotonic() < deadline:
                    only = None  # nothing was sent: not a retry, whatever the operation
                    continue
                unreached.clear()
            elif failure.code == 3004:  # NodeDraining
                node.eject()
            elif failure.code != 5006:  # a deadline that passed says nothing of the node
                node.reached()
            if failure.code == 4005 and not reauthenticated and authorization is not None and self.auth.uses_session:
                _LOG.debug("session expired; re-authenticating")  # R5, outside the budget
                reauthenticated = True
                self.auth.invalidate(authorization)
                continue
            if (
                not failure.retryable
                or delivered[0]
                or retries >= self.settings.max_retries
                or not self._retry_allowed(kind, ctx)
            ):
                raise failure
            retries += 1
            wait = backoff_ms(retries, failure.retry_after_ms) / 1000
            if deadline - time.monotonic() <= wait:
                raise failure
            if kind is Kind.WRITE and sent and _may_have_been_applied(failure):
                only = node
                unknown = unknown or failure
            other_node = only is None
            await asyncio.sleep(wait)

    def _retry_allowed(self, kind: Kind, ctx: OpContext) -> bool:
        if ctx.txn_id is not None:
            return False
        if kind is Kind.READ:
            return self.settings.retry_reads
        if kind is Kind.WRITE:
            return self.settings.retry_writes
        return False

    def read_consistency(self, ctx: OpContext) -> common_pb2.ReadConsistency | None:
        """The read consistency of a call outside a transaction; ``None`` = server default."""
        level = ctx.read_consistency or self.settings.read_consistency
        if level is None or ctx.txn_id is not None:
            return None
        staleness = ctx.max_staleness if ctx.read_consistency is not None else self.settings.max_staleness
        proto = level.level
        rc = common_pb2.ReadConsistency(
            level=common_pb2.ReadConsistencyLevel.Value(f"READ_CONSISTENCY_LEVEL_{proto.name}")
        )
        if staleness is not None and proto in (ReadConsistency.FOLLOWER, ReadConsistency.BOUNDED_STALENESS):
            rc.max_staleness_ms = min(2**32 - 1, round(staleness * 1000))
        if proto is ReadConsistency.SNAPSHOT and ctx.session is not None and ctx.session.causality_token:
            rc.at = ctx.session.causality_token
        return rc

    def write_concern(self, ctx: OpContext) -> common_pb2.WriteConcern.ValueType:
        """The write concern of a write outside a transaction (UNSPECIFIED = server default)."""
        wc = ctx.write_concern or self.settings.write_concern
        if wc is None and self.settings.read_consistency is not None:
            wc = self.settings.read_consistency.alias_concern
        if wc is None or ctx.txn_id is not None:
            return common_pb2.WRITE_CONCERN_UNSPECIFIED
        return common_pb2.WriteConcern.Value(f"WRITE_CONCERN_{wc.name}")

    async def close(self) -> None:
        """Best-effort ``Logout``, then the channels; idempotent."""
        if self.closed:
            return
        self.closed = True
        channel = self._pool.connected()
        if channel is not None and self.auth.authorization is not None and self.auth.uses_session:
            try:
                await auth_pb2_grpc.AuthServiceStub(channel).Logout(
                    auth_pb2.LogoutRequest(),
                    metadata=[("authorization", self.auth.authorization), ("rgn-request-id", uuid7())],
                    timeout=_LOGOUT_TIMEOUT,
                )
            except grpc.aio.AioRpcError as e:
                _LOG.debug("logout at close failed: %s", e.code().name)
        await self._pool.close()
