// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster version transactions (FR-OPS-004, PD-777; database-engine.md §8.1): a node
//! publishing the binary version it runs, and the finalization of an upgrade.
//!
//! Both are serializable system transactions whose reads go to range 1's leaseholder and both
//! read every record under `0x02 'v'`: the node version write sees the cluster version it must
//! be allowed to serve, the finalization sees every node version, and of a node going back to
//! the old binary and a finalization only one commits. That is what makes a rollback before
//! the finalization safe and one after it impossible.

use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_cluster::{
    liveness::{LIVENESS_PREFIX, LivenessRecord, NodeMembership},
    version::{
        ClusterVersionRecord, NodeVersionRecord, VERSION_PREFIX, Version, finalize_target,
        node_version_key,
    },
};
use rustegon_common::Error;

use super::{EmbeddedDb, SystemTxnHandle};

/// What the version records say ([`EmbeddedDb::cluster_versions`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterVersions {
    /// The cluster version record; `None` in a store no node of this milestone opened yet.
    pub cluster: Option<ClusterVersionRecord>,
    /// Every node version record, by node id.
    pub nodes: Vec<NodeVersionRecord>,
    /// The nodes a finalization waits for: every member whose liveness record does not say
    /// `decommissioned`; on a single node (no liveness records), the nodes with a version
    /// record.
    pub members: Vec<u64>,
}

impl ClusterVersions {
    /// `members` with the version each one published, as [`finalize_target`] takes them.
    #[must_use]
    pub fn member_versions(&self) -> Vec<(u64, Option<Version>)> {
        self.members
            .iter()
            .map(|&id| {
                let published = self.nodes.iter().find(|n| n.node_id == id);
                (id, published.map(|n| n.version))
            })
            .collect()
    }
}

fn read(h: &SystemTxnHandle<'_>) -> Result<ClusterVersions, Error> {
    let mut cluster = None;
    let mut nodes = Vec::new();
    for (key, value) in h.scan_prefix(&VERSION_PREFIX)? {
        if key == VERSION_PREFIX {
            cluster = Some(ClusterVersionRecord::decode(&value)?);
        } else {
            nodes.push(NodeVersionRecord::decode(&value)?);
        }
    }
    let mut members = Vec::new();
    for (_, value) in h.scan_prefix(&LIVENESS_PREFIX)? {
        let record = LivenessRecord::decode(&value)?;
        if record.membership != NodeMembership::Decommissioned {
            members.push(record.node_id);
        }
    }
    if members.is_empty() {
        members = nodes.iter().map(|n| n.node_id).collect();
    }
    Ok(ClusterVersions {
        cluster,
        nodes,
        members,
    })
}

fn put_cluster(h: &mut SystemTxnHandle<'_>, version: Version, wall_ns: u64) -> Result<(), Error> {
    h.apply(vec![Mutation::Put {
        key: VERSION_PREFIX.to_vec(),
        value: ClusterVersionRecord {
            version,
            since_wall_ns: wall_ns,
        }
        .encode(),
    }])
}

impl EmbeddedDb {
    /// The version records as range 1's leaseholder has them.
    ///
    /// # Errors
    /// The system transaction's errors (range 1 unavailable); `RGN-5002` for an undecodable
    /// record.
    pub fn cluster_versions(&self) -> Result<ClusterVersions, Error> {
        self.serializable_system_transaction(|h| read(h))
    }

    /// Publishes that node `node_id` runs a binary of version `binary` and returns the cluster
    /// version it serves. A store without a cluster version record is adopted at `binary`
    /// (no release precedes the record). Writes nothing when the node's record already says
    /// `binary`. Blocking.
    ///
    /// # Errors
    /// `RGN-5007` when `binary` may not serve the cluster's version (nothing is written: the
    /// node must stop); the system transaction's errors (the caller tries again).
    pub fn publish_node_version(&self, node_id: u64, binary: Version) -> Result<Version, Error> {
        let wall_ns = self.hlc_now().wall;
        self.serializable_system_transaction(|h| {
            // Reading the cluster version in the transaction that writes the node's record is
            // the safety rule (module docs): never decide from a cached cluster version here.
            let stored = read(h)?;
            let cluster = if let Some(record) = stored.cluster {
                record.version
            } else {
                put_cluster(h, binary, wall_ns)?;
                binary
            };
            binary.check_serves(cluster)?;
            let published = stored.nodes.iter().find(|n| n.node_id == node_id);
            if published.is_none_or(|n| n.version != binary) {
                h.apply(vec![Mutation::Put {
                    key: node_version_key(node_id),
                    value: NodeVersionRecord {
                        node_id,
                        version: binary,
                        since_wall_ns: wall_ns,
                    }
                    .encode(),
                }])?;
            }
            Ok(cluster)
        })
    }

    /// Finalizes the cluster at `binary`, the version of the calling node's binary, and
    /// returns the cluster version afterwards; changes nothing when the cluster is already
    /// there. Blocking.
    ///
    /// # Errors
    /// `RGN-2009` (detail `blocked_by`) while a member that is not decommissioned does not run
    /// `binary`; `RGN-5007` when `binary` may not serve the cluster's version; the system
    /// transaction's errors.
    pub fn finalize_cluster_version(&self, binary: Version) -> Result<Version, Error> {
        let wall_ns = self.hlc_now().wall;
        self.serializable_system_transaction(|h| {
            let stored = read(h)?;
            let cluster = stored.cluster.map_or(binary, |record| record.version);
            let target = finalize_target(binary, cluster, &stored.member_versions())?;
            if stored.cluster.is_none_or(|record| record.version != target) {
                put_cluster(h, target, wall_ns)?;
            }
            Ok(target)
        })
    }
}
