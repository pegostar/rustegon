// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The receiving half of the peer transport: the listener, the identity of each connection and
//! the reassembly of snapshots (module docs of [`super`]).
//!
//! **Staging.** A snapshot's data is kept in memory up to the staging threshold; past it, the
//! data received so far and every later chunk go to a staging file under the staging directory
//! ([`crate::staging`]), each chunk sealed with AES-256-GCM (`FileCipher`, nonce = chunk
//! number) under a key drawn for that file and held only in memory. Range data therefore never reaches the disk in plain
//! text, whether the store is encrypted or not, and no key registry is involved: a staging file
//! is useless after the process ends, and the directory is emptied at every start. Once the
//! last chunk arrived, a snapshot held in memory is stepped into the store with its data; a
//! staged one is stepped without it and the staging file is lent to the store
//! ([`RaftStore::step_staged`]), which installs it straight from the file, decrypting and
//! authenticating one record at a time (PD-296): no install holds more than the threshold in
//! memory, whatever the size of the range. The file is deleted once the store is done with it,
//! installed or refused.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::staging::Staging;
use rustegon_net::{node_name, tokio_rustls::TlsAcceptor};
use rustegon_raft::{
    group::PeerMessage,
    wire::{
        AppliedReport, ClockProbe, ENVELOPE_HEADER_LEN, Envelope, FrameKind, SNAPSHOT_CHUNK_LEN,
        SnapshotHead, TunnelChunk, check_ids, wire_version,
    },
};
use rustegon_sim_api::{Clock, Connection, File, FileSystem, Listener, Rng};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc,
    task::JoinSet,
};
use tracing::{debug, warn};

use super::{Outgoing, PeerConfig, PeerEnv, PeerStats, timed, tunnel::Forwarding};
use crate::{clock_offset::OffsetMonitor, raft_replica::RaftStore};

/// The TLS handshake of an incoming connection must finish within this time.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Wait after a failed `accept` (out of file descriptors, say) before the next one.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// Largest snapshot a receiver accepts: 1 TiB. Above the threshold a snapshot costs disk, not
/// memory; the bound only stops an absurd announced length from filling the staging disk.
const MAX_SNAPSHOT_BYTES: u64 = 1 << 40;

/// What the connections of a listener share.
pub(super) struct Receiver {
    node_id: u64,
    /// Node id of each peer, by the CN of its certificate.
    names: BTreeMap<String, u64>,
    store: Arc<RaftStore>,
    clock: Arc<dyn Clock>,
    fs: Arc<dyn FileSystem>,
    rng: Arc<dyn Rng>,
    staging_dir: PathBuf,
    staging_threshold: u64,
    stats: Arc<PeerStats>,
    /// Numbers staging files.
    next_staging: AtomicU64,
    /// The send queues, for the pongs.
    queues: BTreeMap<u64, mpsc::Sender<Outgoing>>,
    /// Takes the pongs.
    monitor: Arc<OffsetMonitor>,
    /// Takes the tunnel chunks.
    forwarding: Arc<Forwarding>,
    /// Numbers incoming connections (tunnels are tied to the one their chunks arrive on).
    next_conn: AtomicU64,
}

impl Receiver {
    pub(super) fn new(
        config: &PeerConfig,
        env: &PeerEnv,
        stats: &Arc<PeerStats>,
        queues: BTreeMap<u64, mpsc::Sender<Outgoing>>,
        monitor: Arc<OffsetMonitor>,
        forwarding: Arc<Forwarding>,
    ) -> Self {
        Self {
            queues,
            monitor,
            forwarding,
            next_conn: AtomicU64::new(0),
            node_id: config.node_id,
            names: config
                .peers
                .iter()
                .map(|p| (p.name.clone(), p.node_id))
                .collect(),
            store: Arc::clone(&env.store),
            clock: Arc::clone(&env.clock),
            fs: Arc::clone(&env.fs),
            rng: Arc::clone(&env.rng),
            staging_dir: config.staging_dir.clone(),
            staging_threshold: config.staging_threshold,
            stats: Arc::clone(stats),
            next_staging: AtomicU64::new(0),
        }
    }

    /// Hands a message to the store on the blocking pool (the store lock and the log write).
    async fn deliver(&self, range_id: u64, message: PeerMessage) {
        let store = Arc::clone(&self.store);
        if let Err(e) = tokio::task::spawn_blocking(move || store.step(range_id, message)).await {
            warn!(range_id, error = %e, "delivering a raft message failed");
        }
    }

    /// An applied report from `peer`, kept by the store on the blocking pool (its lock).
    async fn applied(&self, peer: u64, report: AppliedReport) {
        let store = Arc::clone(&self.store);
        let kept = tokio::task::spawn_blocking(move || {
            store.note_applied_report(peer, &report.entries);
        });
        if let Err(e) = kept.await {
            warn!(peer, error = %e, "keeping an applied report failed");
        }
    }

    /// A clock probe from `peer` (module docs of [`super`], "Clock probes"): a ping is answered
    /// with this node's physical clock read now, a pong goes to the offset monitor.
    fn clock(&self, peer: u64, kind: FrameKind, probe: &ClockProbe) {
        if kind == FrameKind::ClockPong {
            self.monitor.record(peer, probe, self.clock.monotonic());
            return;
        }
        let out = Outgoing::Clock {
            kind: FrameKind::ClockPong,
            to: peer,
            probe: OffsetMonitor::pong(probe, &*self.clock),
        };
        if self
            .queues
            .get(&peer)
            .is_none_or(|q| q.try_send(out).is_err())
        {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Hands a complete snapshot to the store (module docs, "Staging").
    async fn deliver_snapshot(&self, range_id: u64, done: Done) {
        match done {
            Done::Memory(message) => self.deliver(range_id, message).await,
            Done::Staged(message, staged) => {
                let store = Arc::clone(&self.store);
                let delivered = tokio::task::spawn_blocking(move || {
                    store.step_staged(range_id, message, staged);
                });
                if let Err(e) = delivered.await {
                    warn!(range_id, error = %e, "delivering a staged snapshot failed");
                }
            }
        }
    }
}

/// An error that closes the connection because the peer broke the protocol or its identity.
fn refused(why: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why.to_string())
}

/// Removes what earlier runs left in the staging directory (undecryptable: keys die with the
/// process).
pub(super) async fn clear_staging(fs: &Arc<dyn FileSystem>, dir: &Path) -> io::Result<()> {
    let (fs, dir) = (Arc::clone(fs), dir.to_path_buf());
    tokio::task::spawn_blocking(move || {
        fs.create_dir_all(&dir)?;
        for file in fs.read_dir(&dir)? {
            fs.remove_file(&file)?;
        }
        Ok(())
    })
    .await
    .map_err(io::Error::other)?
}

/// Accepts peer connections until the task is aborted; aborting it also ends every connection
/// it accepted (they live in its [`JoinSet`]).
pub(super) async fn accept_loop(
    mut listener: Box<dyn Listener>,
    acceptor: TlsAcceptor,
    receiver: Arc<Receiver>,
) {
    let mut connections = JoinSet::new();
    loop {
        // Reap finished connections so the set does not grow.
        while connections.try_join_next().is_some() {}
        match listener.accept().await {
            Ok((conn, addr)) => {
                let (acceptor, receiver) = (acceptor.clone(), Arc::clone(&receiver));
                connections.spawn(async move {
                    if let Err(e) = serve(conn, acceptor, &receiver).await {
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            receiver.stats.refused.fetch_add(1, Ordering::Relaxed);
                            warn!(%addr, error = %e, "peer connection refused");
                        } else {
                            debug!(%addr, error = %e, "peer connection closed");
                        }
                    }
                });
            }
            Err(e) => {
                warn!(error = %e, "accepting a peer connection failed");
                receiver.clock.sleep(ACCEPT_RETRY).await;
            }
        }
    }
}

/// One incoming connection: identify the peer, then deliver its frames.
async fn serve(
    conn: Box<dyn Connection>,
    acceptor: TlsAcceptor,
    receiver: &Receiver,
) -> io::Result<()> {
    let mut tls = timed(&*receiver.clock, HANDSHAKE_TIMEOUT, acceptor.accept(conn))
        .await
        .map_err(|e| {
            // A node offering only another peer wire version (module docs of `super`).
            let alpn = e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustegon_net::rustls::Error>())
                .is_some_and(|r| *r == rustegon_net::rustls::Error::NoApplicationProtocol);
            if alpn {
                refused(
                    "the peer offers no peer wire version this node speaks (rgn-peer/3, \
                     rgn-peer/2)",
                )
            } else {
                e
            }
        })?;
    let Some(version) = wire_version(tls.get_ref().1.alpn_protocol()) else {
        return Err(refused(
            "the peer does not speak peer wire version 3 or 2 (rgn-peer/3, rgn-peer/2): a node \
             of another version",
        ));
    };
    // rustls verified the chain against the cluster CA (mTLS is mandatory on this listener).
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(<[_]>::first)
        .ok_or_else(|| refused("no client certificate"))?;
    let name = node_name(leaf).map_err(refused)?;
    let peer = *receiver
        .names
        .get(&name)
        .ok_or_else(|| refused(format!("unknown node {name:?}")))?;
    let conn = receiver.next_conn.fetch_add(1, Ordering::Relaxed);
    let mut assembly = None;
    let result = frames(&mut tls, receiver, peer, conn, version, &mut assembly).await;
    discard(assembly).await;
    // Whatever the peer sent after the last frame read is lost: so are the tunnels it fed.
    receiver.forwarding.fail_connection(peer, conn);
    result
}

/// Drops a partial snapshot (and its staging file) on the blocking pool.
async fn discard(assembly: Option<Assembly>) {
    if let Some(assembly) = assembly {
        let _ = tokio::task::spawn_blocking(move || drop(assembly)).await;
    }
}

/// Reads and delivers the frames of an identified peer until the stream ends.
async fn frames(
    stream: &mut (impl AsyncRead + Unpin),
    receiver: &Receiver,
    peer: u64,
    conn: u64,
    version: u8,
    assembly: &mut Option<Assembly>,
) -> io::Result<()> {
    loop {
        let mut header = [0u8; ENVELOPE_HEADER_LEN];
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let envelope = Envelope::decode(&header).map_err(refused)?;
        // The identity is the certificate's, never the frame's.
        if envelope.from_node != peer || envelope.to_node != receiver.node_id {
            return Err(refused(format!(
                "frame from node {} to node {} on the connection of node {peer}",
                envelope.from_node, envelope.to_node
            )));
        }
        // A kind newer than the connection's version is as unknown as any (PD-769).
        if envelope.kind.needs_version() > version {
            return Err(refused(format!(
                "frame kind {:?} on a peer wire version {version} connection",
                envelope.kind
            )));
        }
        let mut body = vec![0u8; envelope.body_len as usize];
        stream.read_exact(&mut body).await?;
        match envelope.kind {
            FrameKind::AppliedReport => {
                if envelope.range_id != 0 {
                    return Err(refused("applied report for a range"));
                }
                let report = AppliedReport::decode(&body).map_err(refused)?;
                receiver.applied(peer, report).await;
            }
            FrameKind::ClockPing | FrameKind::ClockPong => {
                if envelope.range_id != 0 {
                    return Err(refused("clock probe for a range"));
                }
                let probe = ClockProbe::decode(&body).map_err(refused)?;
                receiver.clock(peer, envelope.kind, &probe);
            }
            FrameKind::TunnelRequest | FrameKind::TunnelReply => {
                if envelope.range_id != 0 {
                    return Err(refused("tunnel chunk for a range"));
                }
                let chunk = TunnelChunk::decode(&body).map_err(refused)?;
                receiver
                    .forwarding
                    .receive(peer, conn, envelope.kind, chunk);
            }
            FrameKind::Message => {
                // A message between head and last chunk abandons the snapshot.
                discard(assembly.take()).await;
                let message = PeerMessage::decode(&body).map_err(refused)?;
                check_ids(&envelope, message.from(), message.to()).map_err(refused)?;
                receiver.deliver(envelope.range_id, message).await;
            }
            FrameKind::SnapshotHead => {
                discard(assembly.take()).await;
                let head = SnapshotHead::decode(&body).map_err(refused)?;
                check_ids(&envelope, head.from, head.to).map_err(refused)?;
                if head.data_len > MAX_SNAPSHOT_BYTES {
                    return Err(refused(format!("snapshot of {} bytes", head.data_len)));
                }
                *assembly = Some(Assembly::new(envelope.range_id, head, receiver));
            }
            FrameKind::SnapshotChunk => {
                let mut partial = assembly
                    .take()
                    .filter(|a| a.range_id == envelope.range_id)
                    .ok_or_else(|| refused("snapshot chunk without its head"))?;
                partial = tokio::task::spawn_blocking(move || {
                    partial.push(body)?;
                    Ok::<_, io::Error>(partial)
                })
                .await
                .map_err(io::Error::other)??;
                *assembly = Some(partial);
            }
        }
        if assembly.as_ref().is_some_and(Assembly::complete)
            && let Some(done) = assembly.take()
        {
            let range_id = done.range_id;
            let done = tokio::task::spawn_blocking(move || done.finish())
                .await
                .map_err(io::Error::other)??;
            receiver
                .stats
                .snapshots_received
                .fetch_add(1, Ordering::Relaxed);
            receiver.deliver_snapshot(range_id, done).await;
        }
    }
}

/// A snapshot being received (module docs, "Staging"). Its methods do file I/O: call them on
/// the blocking pool.
pub(super) struct Assembly {
    range_id: u64,
    head: SnapshotHead,
    received: u64,
    memory: Vec<u8>,
    staging: Option<Staging>,
    threshold: u64,
    fs: Arc<dyn FileSystem>,
    rng: Arc<dyn Rng>,
    path: PathBuf,
}

impl Assembly {
    fn new(range_id: u64, head: SnapshotHead, receiver: &Receiver) -> Self {
        let number = receiver.next_staging.fetch_add(1, Ordering::Relaxed);
        Self::with(
            range_id,
            head,
            receiver.staging_threshold,
            Arc::clone(&receiver.fs),
            Arc::clone(&receiver.rng),
            receiver.staging_dir.join(format!("{number:020}.snap")),
        )
    }

    fn with(
        range_id: u64,
        head: SnapshotHead,
        threshold: u64,
        fs: Arc<dyn FileSystem>,
        rng: Arc<dyn Rng>,
        path: PathBuf,
    ) -> Self {
        Self {
            range_id,
            head,
            received: 0,
            memory: Vec::new(),
            staging: None,
            threshold,
            fs,
            rng,
            path,
        }
    }

    fn complete(&self) -> bool {
        self.received == self.head.data_len
    }

    fn push(&mut self, chunk: Vec<u8>) -> io::Result<()> {
        self.received += chunk.len() as u64;
        if self.received > self.head.data_len {
            return Err(refused("snapshot chunks past the announced length"));
        }
        if self.staging.is_none() && self.received > self.threshold {
            let mut staging = Staging::create(&self.fs, &*self.rng, self.path.clone())?;
            // Records of at most a chunk: reading the file back decrypts one record at a time.
            for part in std::mem::take(&mut self.memory).chunks(SNAPSHOT_CHUNK_LEN) {
                staging.append(part.to_vec())?;
            }
            self.staging = Some(staging);
        }
        if let Some(staging) = &mut self.staging {
            return staging.append(chunk);
        }
        self.memory.extend(chunk);
        Ok(())
    }

    fn finish(mut self) -> io::Result<Done> {
        let Some(staging) = self.staging.take() else {
            let data = std::mem::take(&mut self.memory);
            let message = PeerMessage::from_snapshot(&self.head, data).map_err(refused)?;
            return Ok(Done::Memory(message));
        };
        // The data stays in the file: the message carries the metadata only.
        let head = SnapshotHead {
            data_len: 0,
            ..self.head.clone()
        };
        let message = PeerMessage::from_snapshot(&head, Vec::new()).map_err(refused)?;
        Ok(Done::Staged(message, Arc::new(staging)))
    }
}

/// A complete snapshot.
enum Done {
    /// The snapshot message with its data.
    Memory(PeerMessage),
    /// The snapshot message without its data, and the staging file holding it.
    Staged(PeerMessage, Arc<dyn File>),
}

#[cfg(test)]
mod tests {
    use rustegon_raft::group::Membership;
    use rustegon_sim::{SimFileSystem, workload::rng::SimRng};

    use super::*;

    fn head(data_len: u64) -> SnapshotHead {
        SnapshotHead {
            to: 2,
            from: 1,
            term: 3,
            index: 9,
            snapshot_term: 3,
            membership: Membership::voters([1, 2, 3]),
            data_len,
        }
    }

    /// Past the threshold the snapshot goes to an encrypted staging file: the plaintext never
    /// reaches the disk, the data comes back whole, and the file is gone afterwards.
    #[test]
    fn fr_rep_001_snapshot_staged_encrypted_past_the_threshold() {
        let sim = Arc::new(SimFileSystem::new());
        let fs: Arc<dyn FileSystem> = sim.clone();
        fs.create_dir_all(Path::new("/staging")).unwrap();
        let path = PathBuf::from("/staging/1.snap");
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut assembly = Assembly::with(
            5,
            head(data.len() as u64),
            4096,
            Arc::clone(&fs),
            Arc::new(SimRng::new(7)),
            path.clone(),
        );
        for chunk in data.chunks(3000) {
            assembly.push(chunk.to_vec()).unwrap();
        }
        assert!(assembly.complete());
        let file = fs.open(&path, rustegon_sim_api::OpenMode::Read).unwrap();
        let mut disk = vec![0u8; usize::try_from(file.size().unwrap()).unwrap()];
        file.read_exact_at(&mut disk, 0).unwrap();
        // The 3000 bytes held in memory, then the three later chunks, each sealed.
        assert_eq!(disk.len(), data.len() + 4 * 16, "four sealed records");
        assert!(
            !disk.windows(64).any(|w| data.windows(64).next() == Some(w)),
            "plaintext on disk"
        );
        // The message carries the metadata only; the data is read from the file (PD-296), in
        // pieces that straddle records, as the ingest does.
        let Done::Staged(message, staged) = assembly.finish().unwrap() else {
            panic!("a snapshot past the threshold is staged");
        };
        let (back, bytes) = message.snapshot_parts().unwrap();
        assert_eq!((back, bytes), (head(0), &[][..]));
        assert_eq!(staged.size().unwrap(), data.len() as u64);
        let mut back = vec![0u8; data.len()];
        for (i, piece) in back.chunks_mut(1234).enumerate() {
            staged.read_exact_at(piece, i as u64 * 1234).unwrap();
        }
        assert_eq!(back, data);
        let mut tail = [0u8; 2];
        assert!(
            staged
                .read_exact_at(&mut tail, data.len() as u64 - 1)
                .is_err()
        );
        drop(staged);
        assert_eq!(
            fs.read_dir(Path::new("/staging")).unwrap(),
            Vec::<PathBuf>::new()
        );

        // Below the threshold nothing touches the disk; too many bytes are refused.
        let mut small =
            Assembly::with(5, head(4), 4096, fs.clone(), Arc::new(SimRng::new(1)), path);
        small.push(vec![1, 2]).unwrap();
        assert_eq!(
            fs.read_dir(Path::new("/staging")).unwrap(),
            Vec::<PathBuf>::new()
        );
        assert!(small.push(vec![3, 4, 5]).is_err());
    }
}
