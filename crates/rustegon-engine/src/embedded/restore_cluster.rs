// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Restore of a cluster backup into this cluster or node, with remapped ids (PD-758, DEC-045
//! (8), DEC-047; backup-restore.md "Cluster backup format v2 and cluster restore" §7).
//!
//! 1. [`EmbeddedDb::begin_cluster_restore`]: one transaction creates every target database
//!    (unless it exists) and collection with **new ids** from this cluster's sequence, each
//!    `Offline` (name reserved, invisible), and copies the source's public indexes with new
//!    ids too: index ids are cluster-unique and appear in the keys of the index families, so a
//!    source id could name another object here. The returned [`RestoreMap`] is the restore's
//!    whole state.
//! 2. [`RestoreMap::remap`] rewrites a backed-up key: database and collection ids (bytes 2–10
//!    of every `0x03` key) and, in the index families, the index id (bytes 11–15; id 0, the
//!    TTL expiry index, stays). No value holds one of these ids (data-model.md §3.2). A key of
//!    an index the map does not know (a build in progress at T) is dropped.
//! 3. [`EmbeddedDb::restore_writes`]: puts and deletes in one bounded transaction, refused
//!    outside the spans of the map's collections. Idempotent: a batch replayed after a crash
//!    writes the same values.
//! 4. [`EmbeddedDb::publish_cluster_restore`] (one transaction: every object `Public`) or
//!    [`EmbeddedDb::abandon_cluster_restore`] (every object dropped; the GC removes the data).

use rustegon_catalog::{
    CollectionSpec, DatabaseDescriptor, Descriptor, IndexDescriptor, Mutation, allocate_id,
    create_collection, create_database, get_database,
    index::{codec::encode_index_descriptor, ops::index_descriptor_key},
    restore::{abandon_offline, offline_mutation, publish_offline},
};
use rustegon_common::{Error, ErrorCode};

use super::{EmbeddedDb, apply, catalog};

/// One collection to restore: its source descriptor and public indexes at T, and its name here.
#[derive(Debug, Clone)]
pub struct RestoreCollection {
    /// The name it gets here.
    pub target_name: String,
    /// Its descriptor in the backup.
    pub source: rustegon_catalog::CollectionDescriptor,
    /// Its public indexes in the backup.
    pub indexes: Vec<IndexDescriptor>,
}

/// One database to restore into: created offline unless a public one of `target_name` exists.
#[derive(Debug, Clone)]
pub struct RestoreDatabase {
    /// The name it has here.
    pub target_name: String,
    /// Its descriptor in the backup (options of a database created here).
    pub source: DatabaseDescriptor,
    /// The collections restored into it.
    pub collections: Vec<RestoreCollection>,
}

/// The ids of a restore (module docs): what the restore created, and how source ids map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreMap {
    /// `(source database id, source collection id)` → `(target database id, target collection
    /// id)`.
    pub collections: Vec<((u32, u32), (u32, u32))>,
    /// `(source collection id, source index id)` → target index id.
    pub indexes: Vec<((u32, u32), u32)>,
    /// The offline descriptors created (databases and collections): published or abandoned.
    pub offline: Vec<u32>,
}

fn be(bytes: &[u8]) -> Option<u32> {
    bytes.try_into().ok().map(u32::from_be_bytes)
}

/// Families whose keys carry an index id after the family byte (data-model.md §3.2).
const INDEX_FAMILIES: [u8; 5] = *b"IUFGM";

impl RestoreMap {
    /// `key` of the backup as a key of this cluster (module docs, step 2); `None` for a key of
    /// no restored collection or of an index the map does not know.
    #[must_use]
    pub fn remap(&self, key: &[u8]) -> Option<Vec<u8>> {
        if key.len() < 11 || key[0] != 0x03 {
            return None;
        }
        let source = (be(&key[2..6])?, be(&key[6..10])?);
        let &(_, (db, coll)) = self.collections.iter().find(|(s, _)| *s == source)?;
        let mut out = key.to_vec();
        out[2..6].copy_from_slice(&db.to_be_bytes());
        out[6..10].copy_from_slice(&coll.to_be_bytes());
        if INDEX_FAMILIES.contains(&key[10]) {
            let index = be(key.get(11..15)?)?;
            if index != 0 {
                let &(_, target) = self.indexes.iter().find(|(s, _)| *s == (source.1, index))?;
                out[11..15].copy_from_slice(&target.to_be_bytes());
            }
        }
        Some(out)
    }

    /// Whether `key` lies in the span of a collection this restore created.
    fn owns(&self, key: &[u8]) -> bool {
        key.len() >= 10
            && key[0] == 0x03
            && be(&key[2..6]).zip(be(&key[6..10])).is_some_and(|target| {
                self.collections.iter().any(|(_, t)| *t == target)
                    && self.offline.contains(&target.1)
            })
    }
}

impl EmbeddedDb {
    /// Step 1 (module docs): the offline objects of `plan`, in one transaction.
    ///
    /// # Errors
    /// `RGN-1031` when a target collection name is taken (nothing is created then);
    /// `RGN-1001` for invalid names; transaction errors.
    pub fn begin_cluster_restore(&self, plan: &[RestoreDatabase]) -> Result<RestoreMap, Error> {
        self.run(|txn| {
            let mut map = RestoreMap::default();
            for db in plan {
                let existing = req!(catalog(txn, |r| get_database(r, &db.target_name))?);
                let target = if let Some(existing) = existing {
                    existing
                } else {
                    let created = req!(catalog(txn, |r| create_database(
                        r,
                        &db.target_name,
                        db.source.options.clone()
                    ))?);
                    apply(txn, &created.mutations)?;
                    let offline = req!(offline_mutation(&Descriptor::Database(
                        created.descriptor.clone()
                    )));
                    apply(txn, &[offline])?;
                    map.offline.push(created.descriptor.id);
                    // Public in memory only: collections are created in it below.
                    created.descriptor
                };
                for coll in &db.collections {
                    let spec = CollectionSpec {
                        name: coll.target_name.clone(),
                        kind: coll.source.kind,
                        shard_key: coll.source.shard_key.clone(),
                        options: coll.source.options.clone(),
                    };
                    let created = req!(catalog(txn, |r| create_collection(r, &target, spec))?);
                    apply(txn, &created.mutations)?;
                    let offline = req!(offline_mutation(&Descriptor::Collection(
                        created.descriptor.clone()
                    )));
                    apply(txn, &[offline])?;
                    let new = created.descriptor;
                    map.offline.push(new.id);
                    map.collections.push((
                        (coll.source.database_id, coll.source.id),
                        (target.id, new.id),
                    ));
                    for index in &coll.indexes {
                        let (id, seq) = req!(catalog(txn, |r| allocate_id(r))?);
                        let mut d = index.clone();
                        d.id = id;
                        d.database_id = target.id;
                        d.collection_id = new.id;
                        let put = Mutation::Put {
                            key: index_descriptor_key(new.id, id),
                            value: req!(encode_index_descriptor(&d)),
                        };
                        apply(txn, &[seq, put])?;
                        map.indexes.push(((coll.source.id, index.id), id));
                    }
                }
            }
            Ok(Ok(map))
        })
    }

    /// Step 3 (module docs): `writes` (remapped keys; `None` deletes) in one transaction. The
    /// caller bounds the batch (`txn.max_write_keys`, `txn.max_write_bytes`).
    ///
    /// # Errors
    /// `RGN-1001` for a key outside the restore's collections (nothing is written); transaction
    /// errors.
    pub fn restore_writes(
        &self,
        map: &RestoreMap,
        writes: &[(Vec<u8>, Option<Vec<u8>>)],
    ) -> Result<(), Error> {
        if writes.iter().any(|(k, _)| !map.owns(k)) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "a restore write outside the restored collections",
            ));
        }
        self.run(|txn| {
            for (key, value) in writes {
                match value {
                    Some(v) => txn.put(key, v.clone())?,
                    None => txn.delete(key)?,
                }
            }
            Ok(Ok(()))
        })
    }

    /// Step 4: every object of `map` `Public`, in one transaction.
    ///
    /// # Errors
    /// `RGN-1030` when one is no longer offline; transaction errors.
    pub fn publish_cluster_restore(&self, map: &RestoreMap) -> Result<(), Error> {
        self.run(|txn| {
            for id in &map.offline {
                let m = req!(catalog(txn, |r| publish_offline(r, *id))?);
                apply(txn, &m)?;
            }
            Ok(Ok(()))
        })
    }

    /// Step 4, on failure: every object of `map` dropped, in one transaction; objects no longer
    /// offline are left alone.
    ///
    /// # Errors
    /// Transaction errors.
    pub fn abandon_cluster_restore(&self, map: &RestoreMap) -> Result<(), Error> {
        self.run(|txn| {
            // Collections first, then their databases (the order inside one transaction is
            // immaterial; it keeps the mutations readable in a log).
            for id in map.offline.iter().rev() {
                if let Ok(m) = req!(catalog(txn, |r| Ok(abandon_offline(r, *id)))?) {
                    apply(txn, &m)?;
                }
            }
            Ok(Ok(()))
        })
    }
}
