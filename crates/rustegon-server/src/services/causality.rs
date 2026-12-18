// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Causality tokens (FR-CON-005; consistency.md §2 `session`, §7 (5); protocol.md §2; PD-768).
//!
//! A token names one HLC timestamp: the largest read or commit timestamp the client has been
//! given. Its text is `1.<wall_ns>.<logical>` in decimal (`1` = token version). It is neither
//! secret nor sealed: it only names a timestamp the cluster issued. A data request carrying one
//! merges it into the gateway's HLC before it runs, so what it writes commits above it
//! (monotonic writes, writes-follow-reads), and a `session` read takes it as its floor
//! (read-your-writes, monotonic reads). Every data response returns the largest of the
//! request's token and the timestamps the operation read or committed at.
//!
//! The bound: every node's HLC stays within `max_clock_offset` of every physical clock (the
//! offset monitor stops a node beyond it, consistency.md §6), so a token the cluster issued is
//! never further ahead of this node's physical clock. One beyond it is refused instead of
//! being merged: merging it would drag this node's HLC, hence every later timestamp, forward.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::Timestamp;

/// The request header carrying the token.
const HEADER: &str = "rgn-causality-token";

/// The text of `ts` as a token.
#[must_use]
pub(crate) fn format(ts: Timestamp) -> String {
    format!("1.{}.{}", ts.wall, ts.logical)
}

/// The timestamp named by `text`.
///
/// # Errors
/// RGN-1001 (`field = rgn-causality-token`) for anything but a version-1 token.
pub(crate) fn parse(text: &str) -> Result<Timestamp, Error> {
    let mut parts = text.split('.');
    let parsed = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("1"), Some(wall), Some(logical), None) => wall
            .parse::<u64>()
            .ok()
            .zip(logical.parse::<u32>().ok())
            .filter(|_| decimal(wall) && decimal(logical)),
        _ => None,
    };
    parsed
        .map(|(wall, logical)| Timestamp::new(wall, logical))
        .ok_or_else(|| {
            Error::new(ErrorCode::InvalidArgument, "malformed causality token")
                .with_detail("field", HEADER)
        })
}

/// Plain decimal digits (no sign, which `parse` would accept).
fn decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Checks `ts` against the bound (module docs): its wall time at most `max_offset` ahead of
/// `physical`.
///
/// # Errors
/// RGN-1001 (`field = rgn-causality-token`).
pub(crate) fn check_bound(
    ts: Timestamp,
    physical: SystemTime,
    max_offset: Duration,
) -> Result<(), Error> {
    let now = physical
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(max_offset);
    let limit = u64::try_from(now.as_nanos()).unwrap_or(u64::MAX);
    if ts.wall > limit {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "causality token is ahead of every clock of the cluster",
        )
        .with_detail("field", HEADER));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr_con_005_token_round_trips_and_refuses_other_forms() {
        let ts = Timestamp::new(1_765_000_000_123_456_789, 7);
        assert_eq!(parse(&format(ts)).unwrap(), ts);
        for bad in [
            "",
            "1",
            "1.2",
            "2.1.1",
            "1.1.1.1",
            "1.+1.1",
            "1.1.-1",
            "1.a.1",
            "1..1",
            "ct-1",
            "1.1.4294967296",
        ] {
            let err = parse(bad).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{bad:?}");
        }
    }

    #[test]
    fn fr_con_005_token_beyond_the_clock_bound_is_refused() {
        let physical = UNIX_EPOCH + Duration::from_secs(1000);
        let offset = Duration::from_millis(500);
        let at = |ms: u64| Timestamp::new(ms * 1_000_000, 0);
        check_bound(at(1_000_500), physical, offset).unwrap();
        let err = check_bound(at(1_000_501), physical, offset).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
}
