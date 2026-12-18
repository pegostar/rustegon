// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Forwarding tunnels: byte streams between two nodes carried by the peer transport's frames
//! (PD-445, PD-480; replication.md §2 "Peer frames", "Request forwarding"; FR-MM-001).
//!
//! A node that forwards client requests to the leaseholder opens a [`Tunnel`] to it
//! ([`super::PeerTransport::open_tunnel`]) and speaks HTTP/2 over it; the leaseholder hands every
//! tunnel a peer opens to its acceptor ([`super::PeerTransport::set_tunnel_acceptor`]), which
//! serves the same gRPC services as the client port. The tunnel only moves bytes: requests,
//! streams, deadlines (`grpc-timeout`), cancellation and flow control are HTTP/2's.
//!
//! **Frames.** The opener's bytes travel as [`FrameKind::TunnelRequest`] frames on its
//! connection to the peer, the answers as [`FrameKind::TunnelReply`] frames on the peer's
//! connection back (the streams are one-way, module docs of [`super`]); each body is a
//! [`TunnelChunk`] of at most 1 MiB naming the tunnel by the opener's id. They wait in a queue
//! of their own that the send loop drains only when no Raft message waits, so forwarded
//! requests never push heartbeats out of the bounded Raft queue.
//!
//! **Loss.** A tunnel is a byte stream: one lost chunk corrupts it. A chunk is lost only with
//! the connection that carried it. A node whose own connection to a peer broke (a failed
//! write, a failed dial that drops the queue) ends every tunnel with that peer
//! (`Forwarding::fail_peer`): all of them sent on it. A node whose incoming connection from a
//! peer ended ends the tunnels whose chunks came on it (`Forwarding::fail_connection`), not
//! those a restarted peer opened since on a new one. Readers see the end of the stream, writers
//! an error, and HTTP/2 fails the requests in flight. Nothing is resent; the gateway answers
//! its client with a retryable error (PD-480).
//!
//! **Bounds.** A tunnel buffers what its reader has not taken yet; HTTP/2 flow control keeps
//! that within the stream and connection windows, and a peer that sends past
//! [`MAX_TUNNEL_BUFFER`] anyway gets the tunnel closed. A peer opens at most
//! [`MAX_TUNNELS_PER_PEER`] tunnels here at a time; the requests in flight on one tunnel are
//! bounded by the acceptor's HTTP/2 stream limit.

use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use rustegon_raft::wire::{FrameKind, TUNNEL_CHUNK_LEN, TunnelChunk};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};
use tracing::debug;

use super::Outgoing;

/// Bytes a tunnel holds for its reader before the tunnel is closed: well above the HTTP/2
/// windows (hyper's defaults are a few MiB), so only a peer that ignores flow control hits it.
pub const MAX_TUNNEL_BUFFER: usize = 32 << 20;
/// Tunnels a peer may have open to this node at a time: a gateway uses one per leaseholder and
/// opens another only after the previous one failed.
pub const MAX_TUNNELS_PER_PEER: usize = 8;

/// Hands a tunnel a peer opened (its node id, the tunnel) to the request server.
pub type TunnelAcceptor = Arc<dyn Fn(u64, Tunnel) + Send + Sync>;

/// `(peer, opened by this node, tunnel id)`: ids are the opener's, so the two directions of a
/// pair of nodes never collide.
type Key = (u64, bool, u64);

/// What a tunnel and its registry entry share.
#[derive(Default)]
struct TunnelState {
    /// No more bytes may be sent: the tunnel failed or one side closed it.
    closed: AtomicBool,
    /// Bytes received and not read yet.
    buffered: AtomicUsize,
}

struct Entry {
    inbound: mpsc::UnboundedSender<Vec<u8>>,
    state: Arc<TunnelState>,
    /// The incoming connection the tunnel's chunks arrive on, once one arrived.
    conn: Option<u64>,
}

/// The tunnels of a transport and the queues their chunks leave by.
pub(super) struct Forwarding {
    node_id: u64,
    /// The tunnel queue of each peer (drained by its send loop after the Raft queue).
    queues: BTreeMap<u64, mpsc::UnboundedSender<Outgoing>>,
    /// Whether the send loop of each peer holds a connection: a tunnel to a peer that cannot
    /// be reached fails at once instead of at its first lost chunk.
    connected: BTreeMap<u64, AtomicBool>,
    tunnels: Mutex<BTreeMap<Key, Entry>>,
    next_id: AtomicU64,
    acceptor: Mutex<Option<TunnelAcceptor>>,
}

impl Forwarding {
    /// A registry for `peers`, and the receiving end of each peer's tunnel queue.
    pub(super) fn new(
        node_id: u64,
        peers: &[u64],
    ) -> (Arc<Self>, Vec<(u64, mpsc::UnboundedReceiver<Outgoing>)>) {
        let mut queues = BTreeMap::new();
        let mut receivers = Vec::new();
        for &peer in peers {
            let (tx, rx) = mpsc::unbounded_channel();
            queues.insert(peer, tx);
            receivers.push((peer, rx));
        }
        let forwarding = Arc::new(Self {
            node_id,
            connected: peers.iter().map(|p| (*p, AtomicBool::new(false))).collect(),
            queues,
            tunnels: Mutex::default(),
            next_id: AtomicU64::new(1),
            acceptor: Mutex::default(),
        });
        (forwarding, receivers)
    }

    fn tunnels(&self) -> std::sync::MutexGuard<'_, BTreeMap<Key, Entry>> {
        self.tunnels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn set_acceptor(&self, acceptor: TunnelAcceptor) {
        *self.acceptor.lock().unwrap_or_else(PoisonError::into_inner) = Some(acceptor);
    }

    pub(super) fn set_connected(&self, peer: u64, connected: bool) {
        if let Some(flag) = self.connected.get(&peer) {
            flag.store(connected, Ordering::Release);
        }
    }

    /// Queues a chunk for `peer`; `false` when the transport is gone.
    fn send(&self, peer: u64, kind: FrameKind, chunk: &TunnelChunk) -> bool {
        self.queues.get(&peer).is_some_and(|q| {
            q.send(Outgoing::Tunnel {
                kind,
                to: peer,
                body: chunk.encode(),
            })
            .is_ok()
        })
    }

    /// Opens a tunnel to `peer` (module docs).
    pub(super) fn open(self: &Arc<Self>, peer: u64) -> io::Result<Tunnel> {
        let connected = self
            .connected
            .get(&peer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unknown node {peer}")))?
            .load(Ordering::Acquire);
        if !connected {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("node {peer} is not reachable"),
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let tunnel = self.register((peer, true, id), None);
        let open = TunnelChunk {
            tunnel_id: id,
            open: true,
            close: false,
            data: Vec::new(),
        };
        if !self.send(peer, FrameKind::TunnelRequest, &open) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "peer transport stopped",
            ));
        }
        Ok(tunnel)
    }

    fn register(self: &Arc<Self>, key: Key, conn: Option<u64>) -> Tunnel {
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(TunnelState::default());
        self.tunnels().insert(
            key,
            Entry {
                inbound: tx,
                state: Arc::clone(&state),
                conn,
            },
        );
        Tunnel {
            key,
            forwarding: Arc::clone(self),
            state,
            inbound: rx,
            pending: Vec::new(),
            at: 0,
        }
    }

    /// A chunk `peer` sent in a frame of `kind` on the incoming connection `conn` (the receive
    /// loop; never blocks).
    pub(super) fn receive(
        self: &Arc<Self>,
        peer: u64,
        conn: u64,
        kind: FrameKind,
        chunk: TunnelChunk,
    ) {
        // A request chunk names a tunnel the peer opened, a reply one this node opened.
        let opened_here = kind == FrameKind::TunnelReply;
        let key = (peer, opened_here, chunk.tunnel_id);
        if chunk.open && !opened_here {
            self.accept(key, conn, chunk);
            return;
        }
        let mut tunnels = self.tunnels();
        let Some(entry) = tunnels.get_mut(&key) else {
            drop(tunnels);
            // Unknown: closed here already, or failed with a lost connection: tell the other
            // end, which may not have noticed (a close is never answered, so no ping-pong).
            if !chunk.close {
                self.send_close(key);
            }
            return;
        };
        entry.conn.get_or_insert(conn);
        let buffered = entry
            .state
            .buffered
            .fetch_add(chunk.data.len(), Ordering::AcqRel)
            + chunk.data.len();
        if buffered > MAX_TUNNEL_BUFFER {
            debug!(peer, tunnel = key.2, "tunnel past its buffer; closed");
            if let Some(entry) = tunnels.remove(&key) {
                entry.state.closed.store(true, Ordering::Release);
            }
            drop(tunnels);
            self.send_close(key);
            return;
        }
        if !chunk.data.is_empty() {
            // The reader is gone only if the tunnel was dropped, which removed the entry.
            let _ = entry.inbound.send(chunk.data);
        }
        if chunk.close
            && let Some(entry) = tunnels.remove(&key)
        {
            // The reader still gets what was sent before the close, then the end of stream.
            entry.state.closed.store(true, Ordering::Release);
        }
    }

    fn accept(self: &Arc<Self>, key: Key, conn: u64, chunk: TunnelChunk) {
        let acceptor = self
            .acceptor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let open = self
            .tunnels()
            .keys()
            .filter(|(peer, here, _)| *peer == key.0 && !here)
            .count();
        let Some(acceptor) = acceptor.filter(|_| open < MAX_TUNNELS_PER_PEER) else {
            debug!(
                peer = key.0,
                open, "tunnel refused (no request server, or too many)"
            );
            self.send_close(key);
            return;
        };
        // An id reused by a restarted peer replaces what is left of the old tunnel.
        if let Some(old) = self.tunnels().remove(&key) {
            old.state.closed.store(true, Ordering::Release);
        }
        let tunnel = self.register(key, Some(conn));
        let peer = key.0;
        let rest = TunnelChunk {
            open: false,
            ..chunk
        };
        if !rest.data.is_empty() || rest.close {
            self.receive(peer, conn, FrameKind::TunnelRequest, rest);
        }
        acceptor(peer, tunnel);
    }

    fn send_close(&self, key: Key) {
        let (peer, opened_here, id) = key;
        let kind = if opened_here {
            FrameKind::TunnelRequest
        } else {
            FrameKind::TunnelReply
        };
        let close = TunnelChunk {
            tunnel_id: id,
            open: false,
            close: true,
            data: Vec::new(),
        };
        self.send(peer, kind, &close);
    }

    /// Ends every tunnel with `peer`: a chunk to or from it may have been lost (module docs,
    /// "Loss").
    pub(super) fn fail_peer(&self, peer: u64) {
        let mut tunnels = self.tunnels();
        let keys: Vec<Key> = tunnels.keys().filter(|k| k.0 == peer).copied().collect();
        for key in keys {
            if let Some(entry) = tunnels.remove(&key) {
                entry.state.closed.store(true, Ordering::Release);
            }
        }
        if !self.connected.contains_key(&peer) {
            debug!(
                node = self.node_id,
                peer, "tunnels of an unknown peer failed"
            );
        }
    }

    /// Ends the tunnels with `peer` whose chunks came on the incoming connection `conn`, which
    /// ended: what the peer sent after the last frame read is lost (module docs, "Loss").
    pub(super) fn fail_connection(&self, peer: u64, conn: u64) {
        self.tunnels().retain(|key, entry| {
            let lost = key.0 == peer && entry.conn == Some(conn);
            if lost {
                entry.state.closed.store(true, Ordering::Release);
            }
            !lost
        });
    }

    /// Ends every tunnel (the transport stops).
    pub(super) fn fail_all(&self) {
        for entry in std::mem::take(&mut *self.tunnels()).into_values() {
            entry.state.closed.store(true, Ordering::Release);
        }
    }
}

/// A byte stream to or from another node over the peer transport (module docs). Dropping it
/// closes it on both nodes.
pub struct Tunnel {
    key: Key,
    forwarding: Arc<Forwarding>,
    state: Arc<TunnelState>,
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
    /// The chunk being read, from `at`.
    pending: Vec<u8>,
    at: usize,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("peer", &self.key.0)
            .field("opened_here", &self.key.1)
            .field("id", &self.key.2)
            .finish_non_exhaustive()
    }
}

impl Tunnel {
    /// The node at the other end.
    #[must_use]
    pub fn peer(&self) -> u64 {
        self.key.0
    }

    fn kind(&self) -> FrameKind {
        if self.key.1 {
            FrameKind::TunnelRequest
        } else {
            FrameKind::TunnelReply
        }
    }

    fn broken() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "forwarding tunnel closed")
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.at == this.pending.len() {
            match this.inbound.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    this.state.buffered.fetch_sub(chunk.len(), Ordering::AcqRel);
                    this.pending = chunk;
                    this.at = 0;
                }
                // The entry is gone: closed by the peer or failed. End of stream.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.remaining().min(this.pending.len() - this.at);
        buf.put_slice(&this.pending[this.at..this.at + n]);
        this.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.state.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(Self::broken()));
        }
        // shortcut: the tunnel queue is unbounded; HTTP/2 flow control bounds what a writer
        // may have in flight. Add a byte budget per peer if a non-HTTP/2 user appears.
        let n = buf.len().min(TUNNEL_CHUNK_LEN);
        let chunk = TunnelChunk {
            tunnel_id: this.key.2,
            open: false,
            close: false,
            data: buf[..n].to_vec(),
        };
        if !this.forwarding.send(this.key.0, this.kind(), &chunk) {
            this.state.closed.store(true, Ordering::Release);
            return Poll::Ready(Err(Self::broken()));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Queued chunks are written and flushed by the send loop.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.state.closed.swap(true, Ordering::AcqRel) {
            this.forwarding.send_close(this.key);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let entry = self.forwarding.tunnels().remove(&self.key);
        let was_open = !self.state.closed.swap(true, Ordering::AcqRel);
        if was_open && entry.is_some() {
            self.forwarding.send_close(self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    /// Two registries wired back to back: what node 1 queues for node 2 is received by node 2
    /// and the other way round, as the send and receive loops would.
    struct Pair {
        a: Arc<Forwarding>,
        b: Arc<Forwarding>,
        to_b: mpsc::UnboundedReceiver<Outgoing>,
        to_a: mpsc::UnboundedReceiver<Outgoing>,
    }

    fn pair() -> Pair {
        let (a, mut qa) = Forwarding::new(1, &[2]);
        let (b, mut qb) = Forwarding::new(2, &[1]);
        a.set_connected(2, true);
        b.set_connected(1, true);
        Pair {
            a,
            b,
            to_b: qa.remove(0).1,
            to_a: qb.remove(0).1,
        }
    }

    impl Pair {
        /// Delivers everything queued so far, both ways; returns the number of chunks.
        fn pump(&mut self) -> usize {
            let mut n = 0;
            loop {
                let mut moved = false;
                for (queue, to, from) in
                    [(&mut self.to_b, &self.b, 1), (&mut self.to_a, &self.a, 2)]
                {
                    while let Ok(Outgoing::Tunnel { kind, body, .. }) = queue.try_recv() {
                        to.receive(from, 0, kind, TunnelChunk::decode(&body).unwrap());
                        moved = true;
                        n += 1;
                    }
                }
                if !moved {
                    return n;
                }
            }
        }
    }

    fn accept_into(b: &Forwarding) -> Arc<Mutex<Vec<Tunnel>>> {
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&accepted);
        b.set_acceptor(Arc::new(move |peer, tunnel| {
            assert_eq!(peer, 1);
            sink.lock().unwrap().push(tunnel);
        }));
        accepted
    }

    /// FR-MM-001: bytes cross both ways in order; a close ends the reader's stream after the
    /// bytes sent before it; dropping a tunnel closes it on the other node.
    #[tokio::test]
    async fn tc_mm_007_tunnel_carries_bytes_both_ways_and_closes() {
        let mut p = pair();
        let accepted = accept_into(&p.b);
        let mut out = p.a.open(2).unwrap();
        out.write_all(b"hello ").await.unwrap();
        out.write_all(b"leaseholder").await.unwrap();
        p.pump();
        let mut back = accepted.lock().unwrap().pop().unwrap();
        let mut buf = [0u8; 17];
        back.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello leaseholder");
        back.write_all(b"answer").await.unwrap();
        back.shutdown().await.unwrap();
        p.pump();
        let mut answer = Vec::new();
        out.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"answer");
        assert!(out.write_all(b"x").await.is_err(), "closed by the peer");
        drop((out, back));
        p.pump();
        assert!(p.a.tunnels().is_empty() && p.b.tunnels().is_empty());
    }

    /// A write larger than a chunk goes out in chunks of at most 1 MiB.
    #[tokio::test]
    async fn tc_mm_007_tunnel_writes_are_chunked() {
        let mut p = pair();
        let accepted = accept_into(&p.b);
        let mut out = p.a.open(2).unwrap();
        let data = vec![9u8; TUNNEL_CHUNK_LEN * 2 + 5];
        out.write_all(&data).await.unwrap();
        // The open chunk and three data chunks.
        assert_eq!(p.pump(), 4);
        let mut back = accepted.lock().unwrap().pop().unwrap();
        let mut got = vec![0u8; data.len()];
        back.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);
    }

    /// A lost connection ends every tunnel with that peer: the reader gets the end of the
    /// stream, the writer an error; chunks for the failed tunnel are answered with a close.
    #[tokio::test]
    async fn tc_mm_007_peer_failure_ends_its_tunnels() {
        let mut p = pair();
        let accepted = accept_into(&p.b);
        let mut out = p.a.open(2).unwrap();
        p.pump();
        let mut back = accepted.lock().unwrap().pop().unwrap();
        p.a.fail_peer(2);
        let mut rest = Vec::new();
        out.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, Vec::<u8>::new());
        assert!(out.write_all(b"x").await.is_err());
        // The other node learns it at its next chunk: the opener answers with a close.
        back.write_all(b"late").await.unwrap();
        p.pump();
        let mut rest = Vec::new();
        back.read_to_end(&mut rest).await.unwrap();
        assert!(back.write_all(b"x").await.is_err());
    }

    /// An incoming connection that ended takes the tunnels whose chunks came on it, not those
    /// opened on another connection since (a restarted peer).
    #[tokio::test]
    async fn tc_mm_007_ended_connection_fails_only_its_tunnels() {
        let mut p = pair();
        let accepted = accept_into(&p.b);
        let _first = p.a.open(2).unwrap();
        p.pump();
        // The pump delivers on connection 0; a later tunnel comes on connection 1.
        let open = TunnelChunk {
            tunnel_id: 99,
            open: true,
            close: false,
            data: Vec::new(),
        };
        p.b.receive(1, 1, FrameKind::TunnelRequest, open);
        assert_eq!(accepted.lock().unwrap().len(), 2);
        p.b.fail_connection(1, 0);
        let mut tunnels = std::mem::take(&mut *accepted.lock().unwrap());
        let newer = tunnels.pop().unwrap();
        let mut older = tunnels.pop().unwrap();
        let mut rest = Vec::new();
        older.read_to_end(&mut rest).await.unwrap();
        assert!(older.write_all(b"x").await.is_err());
        assert_eq!(p.b.tunnels().len(), 1, "the newer tunnel stays");
        drop(newer);
    }

    /// No acceptor, too many tunnels, an unreachable or unknown peer: refused.
    #[tokio::test]
    async fn tc_mm_007_tunnels_are_bounded_and_refused_when_unservable() {
        let mut p = pair();
        // Without a request server the tunnel is closed at once.
        let mut out = p.a.open(2).unwrap();
        p.pump();
        let mut rest = Vec::new();
        out.read_to_end(&mut rest).await.unwrap();
        assert!(p.b.tunnels().is_empty());

        let accepted = accept_into(&p.b);
        let mut open = Vec::new();
        for _ in 0..=MAX_TUNNELS_PER_PEER {
            open.push(p.a.open(2).unwrap());
        }
        p.pump();
        assert_eq!(accepted.lock().unwrap().len(), MAX_TUNNELS_PER_PEER);
        let mut last = open.pop().unwrap();
        let mut rest = Vec::new();
        last.read_to_end(&mut rest).await.unwrap();
        assert!(last.write_all(b"x").await.is_err(), "the extra one closed");

        p.a.set_connected(2, false);
        assert_eq!(p.a.open(2).unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert_eq!(p.a.open(7).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    /// A peer that sends past the buffer bound loses the tunnel.
    #[tokio::test]
    async fn tc_mm_007_tunnel_buffer_is_bounded() {
        let mut p = pair();
        let accepted = accept_into(&p.b);
        let mut out = p.a.open(2).unwrap();
        p.pump();
        let back = accepted.lock().unwrap().pop().unwrap();
        // Nobody reads on node 2.
        let chunk = vec![0u8; TUNNEL_CHUNK_LEN];
        for _ in 0..=MAX_TUNNEL_BUFFER / TUNNEL_CHUNK_LEN {
            out.write_all(&chunk).await.unwrap();
        }
        p.pump();
        assert!(p.b.tunnels().is_empty(), "closed past the bound");
        assert!(out.write_all(b"x").await.is_err(), "the opener told");
        drop(back);
    }
}
