// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Stream positions and resume tokens (FR-CDC-003, data-model.md §9; **resume token format 1**,
//! persisted by clients and in subscription records, so it changes only per
//! implementation-rules.md §6; fixture `tests/fixtures/formats/resume_token/1/`).
//!
//! A change stream delivers changes in `(commitTs, key)` order inside each resolved window
//! (`crate::window`), so a position is "everything up to `(ts, key)` was delivered":
//! - after a change event: `(commitTs, engine key of the document)`;
//! - after a resolved event: `(resolvedTs, ∞)` — every change at or below `resolvedTs`.
//!
//! Layout (big endian): `version u8 (= 1) ‖ kind u8 (1 = resolved, 2 = event) ‖ wall u64 ‖
//! logical u32` and, for kind 2, `key_len u32 ‖ key`. Tokens travel as these bytes (gRPC
//! `bytes`) or as their unpadded base64url text (JSON). Decoding is strict (no trailing bytes,
//! no unknown version or kind) and never panics: a token is client input.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{Timestamp, just_below};

/// Resume token format written by this crate.
pub const RESUME_TOKEN_FORMAT: u8 = 1;
const KIND_RESOLVED: u8 = 1;
const KIND_EVENT: u8 = 2;
/// Longest key a token may carry (keys are far shorter; bounds what a client can make us hold).
const MAX_KEY_LEN: usize = 64 << 10;

/// Where a stream stands (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Position {
    /// Every change below this timestamp was delivered, and at it those up to `key`.
    pub ts: Timestamp,
    /// `None`: every change at `ts` was delivered too (a resolved position).
    pub key: Option<Vec<u8>>,
}

impl Position {
    /// After every change at or below `ts`.
    #[must_use]
    pub fn resolved(ts: Timestamp) -> Self {
        Self { ts, key: None }
    }

    /// After the change of `key` at `ts`.
    #[must_use]
    pub fn event(ts: Timestamp, key: Vec<u8>) -> Self {
        Self { ts, key: Some(key) }
    }

    /// Whether the change of `key` at `ts` comes after this position (is still to deliver).
    #[must_use]
    pub fn precedes(&self, ts: Timestamp, key: &[u8]) -> bool {
        if ts != self.ts {
            return ts > self.ts;
        }
        self.key.as_ref().is_some_and(|k| key > k.as_slice())
    }

    /// The exclusive lower timestamp bound of the changes still to deliver: `ts` for a resolved
    /// position, just below it for an event position (changes at `ts` with a larger key).
    #[must_use]
    pub fn lower_bound(&self) -> Timestamp {
        match self.key {
            None => self.ts,
            Some(_) => just_below(self.ts),
        }
    }

    /// The token bytes (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(18 + self.key.as_ref().map_or(0, |k| 4 + k.len()));
        out.push(RESUME_TOKEN_FORMAT);
        out.push(if self.key.is_some() {
            KIND_EVENT
        } else {
            KIND_RESOLVED
        });
        out.extend_from_slice(&self.ts.wall.to_be_bytes());
        out.extend_from_slice(&self.ts.logical.to_be_bytes());
        if let Some(key) = &self.key {
            // Keys are bounded by MAX_KEY_LEN far below u32::MAX (documents keys ≤ 4 KiB).
            let len = u32::try_from(key.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(key);
        }
        out
    }

    /// Decodes [`Position::encode`] output.
    ///
    /// # Errors
    /// `RGN-1001` for anything else (module docs).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bad = |why: &str| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid resume token: {why}"),
            )
            .with_detail("field", "resume_token")
        };
        let [version, kind, rest @ ..] = bytes else {
            return Err(bad("too short"));
        };
        if *version != RESUME_TOKEN_FORMAT {
            return Err(bad("unsupported format"));
        }
        let (Some(wall), Some(logical)) = (rest.get(..8), rest.get(8..12)) else {
            return Err(bad("too short"));
        };
        let ts = Timestamp::new(
            u64::from_be_bytes(wall.try_into().map_err(|_| bad("too short"))?),
            u32::from_be_bytes(logical.try_into().map_err(|_| bad("too short"))?),
        );
        let rest = &rest[12..];
        match *kind {
            KIND_RESOLVED if rest.is_empty() => Ok(Self::resolved(ts)),
            KIND_EVENT => {
                let len = rest
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_be_bytes)
                    .ok_or_else(|| bad("too short"))?;
                let len = usize::try_from(len).map_err(|_| bad("key too long"))?;
                if len > MAX_KEY_LEN || rest.len() != 4 + len {
                    return Err(bad("key length does not match"));
                }
                Ok(Self::event(ts, rest[4..].to_vec()))
            }
            _ => Err(bad("unknown kind or trailing bytes")),
        }
    }

    /// The token as unpadded base64url text (JSON form).
    #[must_use]
    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.encode())
    }

    /// Parses [`Position::to_text`] output.
    ///
    /// # Errors
    /// `RGN-1001` for invalid text or token bytes.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "invalid resume token: not base64url",
            )
            .with_detail("field", "resume_token")
        })?;
        Self::decode(&bytes)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn fr_cdc_003_precedes_orders_by_timestamp_then_key() {
        let t = Timestamp::new(10, 2);
        let r = Position::resolved(t);
        assert!(!r.precedes(t, b"z"));
        assert!(r.precedes(Timestamp::new(10, 3), b""));
        let e = Position::event(t, b"m".to_vec());
        assert!(!e.precedes(t, b"m") && !e.precedes(t, b"a"));
        assert!(e.precedes(t, b"n"));
        assert!(!e.precedes(Timestamp::new(10, 1), b"z"));
        assert!(e.lower_bound() < t && r.lower_bound() == t);
    }

    proptest! {
        #[test]
        fn fr_cdc_003_tokens_round_trip_and_garbage_never_panics(
            wall in any::<u64>(),
            logical in any::<u32>(),
            key in prop::option::of(prop::collection::vec(any::<u8>(), 0..40)),
            garbage in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let p = Position { ts: Timestamp::new(wall, logical), key };
            prop_assert_eq!(Position::decode(&p.encode()).unwrap(), p.clone());
            prop_assert_eq!(Position::from_text(&p.to_text()).unwrap(), p);
            let _ = Position::decode(&garbage);
        }
    }
}
