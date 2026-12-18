// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! KEK rotation support (security.md §6.2, PD-763, AC-EAR-003): the [`KeyRing`] provider and
//! the chain file `keys/previous-keks.enc`.
//!
//! A [`KeyRing`] is the one `KekProvider` every holder of a node's KEK shares (DEK registries,
//! backups, PITR): it wraps with its *active* local KEK and unwraps with whichever member's id
//! the wrapped key names, so DEKs, backups and sidecars written under an older KEK stay
//! readable. [`KeyRing::activate`] switches the active KEK in place (an online rotation): the
//! members live in write-once slots, so [`KekProvider::key_id`] can hand out a reference
//! without locks or `unsafe`; a process accepts at most [`MAX_RING`] KEKs (a restart starts a
//! fresh ring from the chain).
//!
//! The chain file keeps the older KEKs sealed under the active one, so a node restarted with
//! only its newest key can still read what an older one protected, which also lets a rotation
//! interrupted by a crash complete at the next open. Format v1 (little endian):
//! ```text
//! magic "RGNKCHN\x01" (8) ‖ format version u32 = 1 ‖ active KEK id (len u8 ‖ bytes) ‖
//! count u32 ‖ (KEK id (len u8 ‖ bytes) ‖ wrapped len u32 ‖ wrapped)* ‖ xxh3-64 u64
//! ```
//! `wrapped` is the older local KEK wrapped by the active KEK with the M1 wrap scheme (random
//! nonce, AES-256-GCM, the DEK-wrap AAD). Written whole and atomically like the registry
//! (temp, fsync, rename, fsync dir).

use std::{
    hash::Hasher as _,
    io,
    path::Path,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use rustegon_sim_api::{FileSystem, OpenMode, Rng};
use twox_hash::XxHash3_64;

use super::{FileKekProvider, KekId, KekProvider, SecretKey, WrappedKey};
use crate::{
    coding::Reader,
    error::{Result, StorageError},
};

/// Most KEKs one process holds (the active one included).
pub const MAX_RING: usize = 16;
/// File name of the chain inside the keys directory.
pub const CHAIN_FILE_NAME: &str = "previous-keks.enc";
const CHAIN_TMP_NAME: &str = "previous-keks.enc.tmp";
const CHAIN_MAGIC: [u8; 8] = *b"RGNKCHN\x01";
const CHAIN_FORMAT_VERSION: u32 = 1;
/// Upper bound on a chain file (16 KEKs of ~80 bytes each, with ample room).
const MAX_CHAIN_LEN: u64 = 64 << 10;

/// The node's KEKs: the active one and the older ones (module docs).
pub struct KeyRing {
    slots: [OnceLock<Arc<FileKekProvider>>; MAX_RING],
    /// Members set so far; also serialises [`KeyRing::add`] and [`KeyRing::activate`].
    len: Mutex<usize>,
    active: AtomicUsize,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing")
            .field("active", self.key_id())
            .field("members", &self.members().len())
            .finish()
    }
}

impl KeyRing {
    /// A ring holding `active` only.
    #[must_use]
    pub fn new(active: Arc<FileKekProvider>) -> Self {
        let ring = Self {
            slots: std::array::from_fn(|_| OnceLock::new()),
            len: Mutex::new(1),
            active: AtomicUsize::new(0),
        };
        let _ = ring.slots[0].set(active);
        ring
    }

    /// Every member, the active one included, in the order they were added.
    #[must_use]
    pub fn members(&self) -> Vec<Arc<FileKekProvider>> {
        self.slots.iter().filter_map(|s| s.get().cloned()).collect()
    }

    fn active_slot(&self) -> &Arc<FileKekProvider> {
        let i = self.active.load(Ordering::Acquire);
        // `active` only ever points at a slot that `push` set before (slot 0 at `new`); a
        // missing slot would be a bug in this module, answered with the first member.
        self.slots[i]
            .get()
            .or_else(|| self.slots[0].get())
            .unwrap_or_else(|| unreachable!("slot 0 is set at construction"))
    }

    /// The active KEK.
    #[must_use]
    pub fn active(&self) -> Arc<FileKekProvider> {
        Arc::clone(self.active_slot())
    }

    /// The member with id `id`, if any.
    #[must_use]
    pub fn find(&self, id: &KekId) -> Option<Arc<FileKekProvider>> {
        self.slots
            .iter()
            .filter_map(OnceLock::get)
            .find(|p| p.key_id() == id)
            .cloned()
    }

    /// Adds an older KEK (from the chain); a KEK already held is ignored.
    ///
    /// # Errors
    /// [`StorageError::InvalidArgument`] when the ring is full.
    pub fn add(&self, older: Arc<FileKekProvider>) -> Result<()> {
        self.push(older).map(|_| ())
    }

    /// Makes `next` the active KEK (an online rotation, PD-763); the previous active one stays
    /// a member. Returns whether the active KEK changed.
    ///
    /// # Errors
    /// [`StorageError::InvalidArgument`] when the ring is full.
    pub fn activate(&self, next: Arc<FileKekProvider>) -> Result<bool> {
        let index = self.push(next)?;
        let before = self.active.swap(index, Ordering::AcqRel);
        Ok(before != index)
    }

    fn push(&self, provider: Arc<FileKekProvider>) -> Result<usize> {
        let mut len = self.len.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = self
            .slots
            .iter()
            .position(|s| s.get().is_some_and(|p| p.key_id() == provider.key_id()))
        {
            return Ok(i);
        }
        if *len >= MAX_RING {
            return Err(StorageError::InvalidArgument(format!(
                "a process holds at most {MAX_RING} key-encryption keys; restart the node"
            )));
        }
        let index = *len;
        // Only `push` sets slots, under `len`: this slot is empty.
        let _ = self.slots[index].set(provider);
        *len += 1;
        Ok(index)
    }
}

impl KekProvider for KeyRing {
    fn key_id(&self) -> &KekId {
        self.active_slot().key_id()
    }

    fn wrap(&self, key: &SecretKey, rng: &dyn Rng) -> Result<WrappedKey> {
        self.active_slot().wrap(key, rng)
    }

    fn key_ring(&self) -> Option<&KeyRing> {
        Some(self)
    }

    fn unwrap(&self, wrapped: &WrappedKey) -> Result<SecretKey> {
        match self.find(&wrapped.kek_id) {
            Some(p) => p.unwrap(wrapped),
            None => Err(StorageError::key_unavailable(format!(
                "key wrapped under KEK {}, which this node does not hold (active KEK {})",
                wrapped.kek_id,
                self.key_id()
            ))),
        }
    }
}

fn checksum(data: &[u8]) -> u64 {
    let mut h = XxHash3_64::new();
    h.write(data);
    h.finish()
}

fn put_id(out: &mut Vec<u8>, id: &KekId) {
    // Lossless: KekId::new bounds the length to 255.
    #[allow(clippy::cast_possible_truncation)]
    out.push(id.as_str().len() as u8);
    out.extend_from_slice(id.as_str().as_bytes());
}

fn get_id(r: &mut Reader<'_>) -> Option<KekId> {
    let len = r.u8()?;
    let text = std::str::from_utf8(r.bytes(usize::from(len))?).ok()?;
    KekId::new(text).ok()
}

/// Encodes the chain of `keys`: every member but the active one, sealed under the active one.
///
/// # Errors
/// [`StorageError::KeyUnavailable`] if the active KEK cannot wrap.
pub fn encode_chain(keys: &KeyRing, rng: &dyn Rng) -> Result<Vec<u8>> {
    let active = keys.active();
    let older: Vec<_> = keys
        .members()
        .into_iter()
        .filter(|p| p.key_id() != active.key_id())
        .collect();
    let mut out = Vec::new();
    out.extend_from_slice(&CHAIN_MAGIC);
    out.extend_from_slice(&CHAIN_FORMAT_VERSION.to_le_bytes());
    put_id(&mut out, active.key_id());
    // Lossless: at most MAX_RING members.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(older.len() as u32).to_le_bytes());
    for p in older {
        let wrapped = active.wrap(p.local_key(), rng)?;
        put_id(&mut out, p.key_id());
        // Lossless: a wrapped local key is 60 bytes.
        #[allow(clippy::cast_possible_truncation)]
        out.extend_from_slice(&(wrapped.bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&wrapped.bytes);
    }
    let sum = checksum(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    Ok(out)
}

/// Adds to `ring` the older KEKs of a chain file's bytes. A chain sealed under a KEK the ring
/// does not hold is ignored (returns `false`): it belongs to a newer key than the configured
/// one, and the registries then name what they need.
///
/// # Errors
/// [`StorageError::Corruption`] for a damaged file or one of a newer format;
/// [`StorageError::KeyUnavailable`] if an entry does not unwrap.
pub fn load_chain(ring: &KeyRing, data: &[u8]) -> Result<bool> {
    let corrupt = |what: &str| StorageError::corruption(format!("KEK chain: {what}"));
    let Some(end) = data.len().checked_sub(8) else {
        return Err(corrupt("truncated"));
    };
    let stored = Reader::new(&data[end..])
        .u64()
        .ok_or_else(|| corrupt("truncated"))?;
    if stored != checksum(&data[..end]) {
        return Err(corrupt("checksum mismatch"));
    }
    let mut r = Reader::new(&data[..end]);
    if r.bytes(CHAIN_MAGIC.len()) != Some(&CHAIN_MAGIC[..]) {
        return Err(corrupt("bad magic"));
    }
    match r.u32() {
        Some(CHAIN_FORMAT_VERSION) => {}
        Some(v) => return Err(corrupt(&format!("unsupported format version {v}"))),
        None => return Err(corrupt("truncated")),
    }
    let sealed_under = get_id(&mut r).ok_or_else(|| corrupt("bad KEK id"))?;
    let Some(opener) = ring.find(&sealed_under) else {
        return Ok(false);
    };
    let count = r.u32().ok_or_else(|| corrupt("truncated"))?;
    for _ in 0..count {
        let id = get_id(&mut r).ok_or_else(|| corrupt("bad KEK id"))?;
        let len = r.u32().ok_or_else(|| corrupt("truncated"))?;
        let bytes = r
            .bytes(len as usize)
            .ok_or_else(|| corrupt("truncated"))?
            .to_vec();
        let key = opener.unwrap(&WrappedKey {
            kek_id: sealed_under.clone(),
            bytes,
        })?;
        let older = FileKekProvider::from_key(key);
        if older.key_id() != &id {
            return Err(corrupt("an entry does not match its KEK id"));
        }
        ring.add(Arc::new(older))?;
    }
    if !r.is_empty() {
        return Err(corrupt("trailing bytes"));
    }
    Ok(true)
}

/// Writes the chain of `keys` into `dir` atomically.
///
/// # Errors
/// I/O errors; as [`encode_chain`].
pub fn write_chain(fs: &dyn FileSystem, dir: &Path, keys: &KeyRing, rng: &dyn Rng) -> Result<()> {
    let data = encode_chain(keys, rng)?;
    let tmp = dir.join(CHAIN_TMP_NAME);
    let mut file = fs.open(&tmp, OpenMode::Truncate)?;
    file.append(&data)?;
    file.sync_data()?;
    // Close before renaming: Windows refuses to rename a file with an open handle.
    drop(file);
    fs.rename(&tmp, &dir.join(CHAIN_FILE_NAME))?;
    fs.sync_dir(dir)?;
    Ok(())
}

/// Reads the chain file of `dir` into `ring`, if there is one (`Ok(false)` when absent or
/// sealed under a KEK the ring does not hold).
///
/// # Errors
/// As [`load_chain`]; I/O errors.
pub fn read_chain(fs: &dyn FileSystem, dir: &Path, ring: &KeyRing) -> Result<bool> {
    let file = match fs.open(&dir.join(CHAIN_FILE_NAME), OpenMode::Read) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let size = file.size()?;
    if size > MAX_CHAIN_LEN {
        return Err(StorageError::corruption(format!(
            "KEK chain of {size} bytes exceeds {MAX_CHAIN_LEN}"
        )));
    }
    // Lossless: bounded by MAX_CHAIN_LEN.
    #[allow(clippy::cast_possible_truncation)]
    let mut data = vec![0u8; size as usize];
    file.read_exact_at(&mut data, 0)?;
    load_chain(ring, &data)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rustegon_sim_api::OsRng;

    use super::*;

    fn kek(byte: u8) -> Arc<FileKekProvider> {
        Arc::new(FileKekProvider::from_key(SecretKey::from_bytes([byte; 32])))
    }

    #[test]
    fn pd_763_ring_wraps_with_the_active_and_unwraps_any_member() {
        let ring = KeyRing::new(kek(1));
        let dek = SecretKey::from_bytes([9; 32]);
        let old = ring.wrap(&dek, &OsRng).unwrap();
        assert_eq!(&old.kek_id, kek(1).key_id());
        assert!(ring.activate(kek(2)).unwrap());
        assert!(!ring.activate(kek(2)).unwrap(), "same key: no change");
        assert_eq!(ring.key_id(), kek(2).key_id());
        let new = ring.wrap(&dek, &OsRng).unwrap();
        assert_eq!(&new.kek_id, kek(2).key_id());
        for w in [old, new] {
            assert_eq!(ring.unwrap(&w).unwrap().expose(), dek.expose());
        }
        let stranger = kek(3).wrap(&dek, &OsRng).unwrap();
        assert!(matches!(
            ring.unwrap(&stranger),
            Err(StorageError::KeyUnavailable(_))
        ));
    }

    #[test]
    fn pd_763_chain_round_trip_and_refusals() {
        let ring = KeyRing::new(kek(1));
        ring.activate(kek(2)).unwrap();
        ring.activate(kek(3)).unwrap();
        let data = encode_chain(&ring, &OsRng).unwrap();
        // A node restarted with only KEK 3 recovers 1 and 2 from the chain.
        let fresh = KeyRing::new(kek(3));
        assert!(load_chain(&fresh, &data).unwrap());
        assert!(fresh.find(kek(1).key_id()).is_some());
        assert!(fresh.find(kek(2).key_id()).is_some());
        // Sealed under a KEK the ring does not hold: ignored.
        assert!(!load_chain(&KeyRing::new(kek(4)), &data).unwrap());
        // Damage is corruption.
        let mut bad = data.clone();
        bad[20] ^= 1;
        assert!(matches!(
            load_chain(&fresh, &bad),
            Err(StorageError::Corruption(_))
        ));
        assert!(load_chain(&fresh, &data[..data.len() - 1]).is_err());
    }

    #[test]
    fn pd_763_ring_holds_at_most_max_ring_keys() {
        let ring = KeyRing::new(kek(0));
        for b in 1..u8::try_from(MAX_RING).unwrap() {
            ring.activate(kek(b)).unwrap();
        }
        assert!(ring.activate(kek(200)).is_err());
        assert_eq!(ring.members().len(), MAX_RING);
    }

    /// The v1 chain format byte for byte (`tests/fixtures/formats/kek-chain/1/`; rewrite with
    /// `RUSTEGON_WRITE_FIXTURES=1`), and the reader on the fixture.
    #[test]
    fn pd_763_chain_v1_fixture() {
        use crate::encryption::tests::TestRng;

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/formats/kek-chain/1")
            .join(CHAIN_FILE_NAME);
        let ring = KeyRing::new(kek(1));
        ring.activate(kek(2)).unwrap();
        let data = encode_chain(&ring, &TestRng::default()).unwrap();
        if std::env::var("RUSTEGON_WRITE_FIXTURES").is_ok_and(|v| v == "1") {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &data).unwrap();
        }
        let fixture = std::fs::read(&path).unwrap();
        assert_eq!(fixture, data, "chain v1 bytes changed");
        let fresh = KeyRing::new(kek(2));
        assert!(load_chain(&fresh, &fixture).unwrap());
        assert!(fresh.find(kek(1).key_id()).is_some());
    }
}
