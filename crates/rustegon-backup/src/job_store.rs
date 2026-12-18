// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The durable job store over the engine (PD-755; database-engine.md §7): every job
//! transaction is a serializable system transaction whose reads go to range 1's leaseholder
//! ([`EmbeddedDb::serializable_system_transaction`]), so the lease rules of `rustegon-jobs`
//! hold between the nodes of a cluster.

use std::sync::Arc;

use rustegon_catalog::{CatalogRead, Mutation, ops::KvPairs};
use rustegon_common::Error;
use rustegon_engine::{EmbeddedDb, embedded::SystemTxnHandle};
use rustegon_jobs::{JobStore, JobTxn};

/// Job records in the engine's `/sys` keyspace.
#[derive(Debug, Clone)]
pub struct EngineJobStore(pub Arc<EmbeddedDb>);

/// A system transaction seen as a job transaction.
struct Handle<'a, 'b>(&'a mut SystemTxnHandle<'b>);

impl CatalogRead for Handle<'_, '_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.0.get(key)
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<KvPairs, Error> {
        self.0.scan_prefix(prefix)
    }
}

impl JobTxn for Handle<'_, '_> {
    fn apply(&mut self, mutations: Vec<Mutation>) -> Result<(), Error> {
        self.0.apply(mutations)
    }
}

impl JobStore for EngineJobStore {
    fn transact<T>(
        &self,
        body: &mut dyn FnMut(&mut dyn JobTxn) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.0
            .serializable_system_transaction(|t| body(&mut Handle(t)))
    }
}
