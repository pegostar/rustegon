// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Catalog side of the restore of a cluster backup (PD-758, DEC-047; backup-restore.md
//! "Cluster backup format v2 and cluster restore" §7): objects are created `Offline` (name
//! reserved, invisible: every lookup by name or id goes through a `Public` check), filled, then
//! published or abandoned in one transaction each.

use crate::{
    codec::encode_descriptor,
    descriptor::{Descriptor, DescriptorState},
    error::{CatalogError, CatalogResult, ObjectKind},
    keys,
    ops::{CatalogRead, Mutation, drop_mutations, get_descriptor},
};

/// The mutation rewriting `desc` as [`DescriptorState::Offline`] (same version: it was created
/// in the same transaction).
///
/// # Errors
/// Encoding errors.
pub fn offline_mutation(desc: &Descriptor) -> CatalogResult<Mutation> {
    let mut desc = desc.clone();
    set_state(&mut desc, DescriptorState::Offline);
    Ok(Mutation::Put {
        key: keys::descriptor_key(desc.id()),
        value: encode_descriptor(&desc)?,
    })
}

fn set_state(desc: &mut Descriptor, state: DescriptorState) {
    match desc {
        Descriptor::Database(d) => d.state = state,
        Descriptor::Collection(c) => c.state = state,
    }
}

fn bump(desc: &mut Descriptor) {
    match desc {
        Descriptor::Database(d) => d.version += 1,
        Descriptor::Collection(c) => c.version += 1,
    }
}

/// The offline descriptor `id`, read at the caller's snapshot.
fn offline(r: &impl CatalogRead, id: u32) -> CatalogResult<Descriptor> {
    match get_descriptor(r, id)? {
        Some(d) if d.state() == DescriptorState::Offline => Ok(d),
        _ => Err(CatalogError::NotFound {
            kind: ObjectKind::Collection,
            name: format!("restored object {id}"),
            hint: Some("not being restored"),
        }),
    }
}

/// Publishes the offline object `id`: `Public`, `version + 1`.
///
/// # Errors
/// [`CatalogError::NotFound`] when `id` is not offline; read and encoding errors.
pub fn publish_offline(r: &impl CatalogRead, id: u32) -> CatalogResult<Vec<Mutation>> {
    let mut desc = offline(r, id)?;
    set_state(&mut desc, DescriptorState::Public);
    bump(&mut desc);
    Ok(vec![Mutation::Put {
        key: keys::descriptor_key(desc.id()),
        value: encode_descriptor(&desc)?,
    }])
}

/// Abandons the offline object `id` as a drop does: name released, `Dropping`, data span left
/// to the GC.
///
/// # Errors
/// [`CatalogError::NotFound`] when `id` is not offline; read and encoding errors.
pub fn abandon_offline(r: &impl CatalogRead, id: u32) -> CatalogResult<Vec<Mutation>> {
    drop_mutations(offline(r, id)?)
}
