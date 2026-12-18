// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Changing the options of an existing collection: validator, `validationLevel`,
//! `validationAction` (FR-SCH-002; feature-analysis F03 "adding a validator to a collection with
//! non-conforming documents is allowed").
//!
//! Like every catalog operation it only returns mutations, applied by the caller in its own
//! transaction (see [`crate::ops`]). Existing documents are **not** checked: a validator applies
//! to later writes, and `moderate` exists precisely so that documents written before it can
//! still be updated. The change is one descriptor write with `version + 1`; validator caches
//! are keyed by version, so the next write sees the new options. Cluster-wide propagation (the
//! two-version lease invariant of database-engine.md §2.2–§2.3) arrives with schema leases in
//! M6; on a single node the transaction makes the switch atomic.

use crate::{
    codec::encode_descriptor,
    descriptor::{CollectionDescriptor, CollectionOptions, Descriptor, DescriptorState},
    error::{CatalogError, CatalogResult, ObjectKind},
    keys,
    ops::{CatalogRead, Created, Mutation, get_descriptor},
    validator::Validator,
};

/// Checks options before they are stored: a validator compiles (so a stored one always compiles,
/// FR-SCH-002), a revision limit is at least 1 and durations fit the catalog's `int64` (FR-TTL-001,
/// FR-REV-001).
///
/// # Errors
/// [`CatalogError::InvalidArgument`] otherwise.
pub fn check_options(options: &CollectionOptions) -> CatalogResult<()> {
    if let Some(text) = &options.validator {
        Validator::compile(text)?;
    }
    let too_long = |s: Option<u64>| s.is_some_and(|s| i64::try_from(s).is_err());
    if let Some(t) = &options.ttl
        && too_long(t.expire_after_secs)
    {
        return Err(CatalogError::InvalidArgument("TTL too long".into()));
    }
    if let Some(r) = &options.revisions {
        if r.max_revisions == 0 {
            return Err(CatalogError::InvalidArgument(
                "revisions: MAX must be at least 1".into(),
            ));
        }
        if too_long(r.max_age_secs) {
            return Err(CatalogError::InvalidArgument(
                "revisions: MAX AGE too long".into(),
            ));
        }
    }
    Ok(())
}

/// Prepares replacing the options of `collection` by `options`. The descriptor is re-read at
/// the caller's snapshot, so a stale cached copy cannot write an older version back.
///
/// The returned [`Created`] carries the updated descriptor (version + 1) and its single
/// mutation.
///
/// # Errors
/// [`CatalogError::NotFound`] if the collection is gone or being dropped;
/// [`CatalogError::InvalidArgument`] if the validator does not compile; read and encoding
/// errors.
pub fn set_collection_options(
    r: &impl CatalogRead,
    collection: &CollectionDescriptor,
    options: CollectionOptions,
) -> CatalogResult<Created<CollectionDescriptor>> {
    check_options(&options)?;
    let mut current = match get_descriptor(r, collection.id)? {
        Some(Descriptor::Collection(c)) if c.state == DescriptorState::Public => c,
        _ => {
            return Err(CatalogError::NotFound {
                kind: ObjectKind::Collection,
                name: collection.name.clone(),
                hint: None,
            });
        }
    };
    current.options = options;
    current.version += 1;
    let value = encode_descriptor(&Descriptor::Collection(current.clone()))?;
    Ok(Created {
        mutations: vec![Mutation::Put {
            key: keys::descriptor_key(current.id),
            value,
        }],
        descriptor: current,
    })
}

/// Replaces the options of a public database (ADR-049 point 7: the XDC role). The returned
/// [`Created`] carries the updated descriptor (version + 1) and its single mutation.
///
/// # Errors
/// [`CatalogError::NotFound`] if the database is gone or being dropped; read and encoding
/// errors.
pub fn set_database_options(
    r: &impl CatalogRead,
    database: &crate::descriptor::DatabaseDescriptor,
    options: crate::descriptor::DatabaseOptions,
) -> CatalogResult<Created<crate::descriptor::DatabaseDescriptor>> {
    let mut current = match get_descriptor(r, database.id)? {
        Some(Descriptor::Database(d)) if d.state == DescriptorState::Public => d,
        _ => {
            return Err(CatalogError::NotFound {
                kind: ObjectKind::Database,
                name: database.name.clone(),
                hint: None,
            });
        }
    };
    current.options = options;
    current.version += 1;
    let value = encode_descriptor(&Descriptor::Database(current.clone()))?;
    Ok(Created {
        mutations: vec![Mutation::Put {
            key: keys::descriptor_key(current.id),
            value,
        }],
        descriptor: current,
    })
}
