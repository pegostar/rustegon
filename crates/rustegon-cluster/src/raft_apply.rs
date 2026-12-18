// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The apply path of a Raft replica: a committed entry of a range's group applied to the
//! engine (replication.md §2 "Raft groups over raft-rs", "Command format v1"; FR-REP-001).
//!
//! Every committed entry advances the range's [`RangeAppliedState`], whatever its kind, in one
//! engine batch with its effects, through the apply path every replica shares
//! ([`apply_command`]): a command applies its operations; the empty entry of a new leader
//! applies nothing; a membership change stores the configuration now in force at the
//! range-id-local key `0x01 'r' range_id 'm'` (meta slot). So after a crash the engine names
//! one log position and holds exactly the effects up to it, the configuration included, and a
//! replica reopens its group with [`read_membership`] and the applied index.
//!
//! The engine has no WAL: a crash loses the unflushed batches and the applied state goes back
//! with them; the entries are still in the log (a Raft entry is applied only once it is
//! durable there) and are handed out again from the applied index.

use rustegon_mvcc::{
    MvccError, RangeAppliedState, ReplicaCommand, ReplicaError,
    key::LOCAL_PREFIX,
    meta_key,
    replica::{LOCAL_RANGE_ID_MARKER, apply_command},
};
use rustegon_raft::group::{Committed, Membership};
use rustegon_storage::{LsmEngine, SeqNo, WriteBatch};

/// Range-id-local tag of the group's configuration (data-model.md §3.2).
pub const MEMBERSHIP_TAG: u8 = b'm';

/// The engine key of a range's configuration: the meta slot of `0x01 'r' range_id 'm'`.
#[must_use]
pub fn membership_key(range_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(11);
    key.push(LOCAL_PREFIX);
    key.push(LOCAL_RANGE_ID_MARKER);
    key.extend_from_slice(&range_id.to_be_bytes());
    key.push(MEMBERSHIP_TAG);
    meta_key(&key)
}

/// The configuration stored by the last applied membership change of `range_id`; `None` when
/// none was applied (the group still has its bootstrap configuration).
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable value.
pub fn read_membership(
    engine: &LsmEngine,
    range_id: u64,
) -> Result<Option<Membership>, ReplicaError> {
    let Some(bytes) = engine
        .get(&membership_key(range_id), None)
        .map_err(MvccError::from)?
    else {
        return Ok(None);
    };
    Membership::decode(&bytes)
        .map(Some)
        .map_err(|e| MvccError::Corruption(format!("range {range_id}: {e}")).into())
}

/// Applies committed entry `entry` on top of `state` (module docs). Returns the new state and
/// the engine seqno of its batch. `descriptor`: for a membership change, the range's
/// descriptor with the new replicas, written in the same batch (PD-671); ignored otherwise.
///
/// # Errors
/// [`MvccError::InvalidArgument`] if the entry does not directly follow `state` (nothing is
/// written); [`MvccError::Corruption`] for a command payload that does not decode; storage
/// errors (nothing is applied then).
pub fn apply_committed(
    engine: &LsmEngine,
    state: &RangeAppliedState,
    entry: Committed,
    descriptor: Option<&crate::range_desc::RangeDescriptor>,
) -> Result<(RangeAppliedState, SeqNo), ReplicaError> {
    // An entry without a command keeps the replica's time lag where it is.
    let no_command = |batch| ReplicaCommand::new(state.max_ts, batch);
    let (index, term, command) = match entry {
        Committed::Command {
            index,
            term,
            payload,
        } => (index, term, ReplicaCommand::decode(&payload)?),
        Committed::Empty { index, term } => (index, term, no_command(WriteBatch::new())),
        Committed::Membership {
            index,
            term,
            membership,
        } => {
            let mut batch = WriteBatch::new();
            batch.put(&membership_key(state.range_id), membership.encode());
            // The range's descriptor follows its configuration in the same batch (PD-671):
            // every replica applies the same change to the same replicated descriptor.
            if let Some(descriptor) = descriptor {
                crate::range_desc::put_descriptor(&mut batch, descriptor);
            }
            (index, term, no_command(batch))
        }
    };
    Ok(apply_command(engine, state, index, term, command)?)
}
