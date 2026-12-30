# Release notes

What an operator or an application developer needs to know when changing version. Newest first; the entry of a lane is written before its merge.

## 0.3.1 (2026-12-29)

### Upgrade as soon as possible: an acknowledged transaction could lose part of its writes
**Affected: 0.3.0 and every build with parallel commit (since 2026-12-05).** A transaction whose keys lie in more than one range could be acknowledged as committed and later lose some of them; the write of one document counts too when an index entry of it lies in another range. A store that never split has one range and is not affected (`GET /api/v1/cluster/ranges`, `SHOW RANGES`). It took two things together: the final write of its transaction record failed after the commit was decided (a change of leader, a deadline), and another transaction on the same node met one of its keys in between. The recovery then aborted a transaction the client had been told was committed. Nothing in a log or an answer points at the loss, so data written before the upgrade can only be checked by the application. No configuration avoids it; the fix needs no data migration. (PD-827, AC-TXN-002)

### Fixed
- **An overloaded cluster could stop itself.** On a cluster with more than one range, more calls than it could serve took every thread that also runs the Raft ticks: nodes that were well were taken for dead, and the cluster did not recover while the load lasted. Affects 0.3.0 too. (PD-829)
- **Change streams that stopped.** A transaction whose rollback failed, or whose commit had an unknown outcome, held back every change stream until its node restarted, and could fail backups and point-in-time recovery fences. (PD-825)
- **Errors during a failover.** Calls sent while a new leader takes over now wait for it, within their deadline and for at most 10 s, instead of failing at once with `RGN-3002`. Only a call already sent to the failed node may still fail, with an unknown outcome. (PD-828)
- **Rust driver: writes of many seconds after a node died.** Calls waiting for a connection to it now go to another node together, not one after the other. (FR-DRV-005)
- **.NET driver with `tlsServerName`: the same wait**, up to a minute with 32 calls and a node that does not answer. The Go, Java, Node.js and Python drivers never had it. (FR-DRV-001)
- **Internal error codes.** `RGN-3001` and `RGN-3003` no longer reach clients: they arrive as a retryable `RGN-3002` with `details.reason = "not_run"`, which says that the request surely did not run. Code that tested for `RGN-3001` should test for `RGN-3002`. (DEC-076)
- `CREATE INDEX` on a cluster could be refused for good with `RGN-1001` when ranges merged meanwhile. (PD-821)
- Transactions on contended keys no longer collapse at rates the store carried a moment before; see the limit below. (PD-826)

### Changed
- **Writes in a cluster** of several documents in one statement are sent together (ADR-056).
- **Linux: three glibc arenas** instead of two (DEC-078): faster small concurrent reads, somewhat more memory.
- **A cluster without a quorum** answers calls that need a leader after up to 10 s, no longer at once. Set a deadline on calls that must fail sooner. (PD-828)

### Upgrading a cluster
No persisted format changes. Nodes of 0.3.0 and of this version can run side by side during a rolling upgrade: an older node refuses the new batched writes before running them, and they are sent again one by one. The fix of PD-827 works on the nodes that have it: finish the upgrade on every node.

### Known limits
- Transactions that all update the same few keys still abort and retry heavily above the rate the store sustains, and that rate is much lower in a cluster than on one node (PD-826, transaction-management.md §5).
