// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Reads a gateway serves itself in a store of one range (FR-CON-001; consistency.md §2;
//! PD-767).
//!
//! In a store of one range the gRPC listener forwards every data-plane call of a node without
//! the lease to the leaseholder before reading it ([`super::forward`]). A read at a level a
//! replica may serve (`follower`, `bounded_staleness`, `session`, `snapshot`) must not be:
//! its point is to be served by the nearest replica, also when the leaseholder is far or gone.
//! So for the calls that can carry such a read — `DocumentService.Get`/`GetMany` and
//! `QueryService.Execute` outside a transaction — the request message is read first and the
//! call stays here when its level is one of those. The cursor such an `Execute` leaves lives
//! here, so `GetMore`/`KillCursor` naming a cursor of this node stay too. Everything else is
//! forwarded as before. Here, the transaction coordinator routes each range read to the local
//! replica or the leaseholder (`rustegon_txn::Txn::read_at`), as on a split store, where no
//! call is forwarded. An explicit transaction begun with such a level still runs on the
//! leaseholder (its later statements are forwarded there).

use bytes::Bytes;
use http_body::Body;
use http_body_util::{BodyExt as _, Full, Limited, combinators::UnsyncBoxBody};
use prost::Message;
use rustegon_proto::v1 as pb;
use tonic::{Status, codegen::StdError};

use crate::services::DataServices;

/// A request body of any origin (the listener's, or one read here and replayed).
pub(crate) type BoxedBody = UnsyncBoxBody<Bytes, Status>;

/// The largest request read here (the server's gRPC message limit is below it).
const MAX_PEEK: usize = 16 << 20;

const GET: &str = "/rustegon.v1.DocumentService/Get";
const GET_MANY: &str = "/rustegon.v1.DocumentService/GetMany";
const EXECUTE: &str = "/rustegon.v1.QueryService/Execute";
const GET_MORE: &str = "/rustegon.v1.QueryService/GetMore";
const KILL_CURSOR: &str = "/rustegon.v1.QueryService/KillCursor";

/// Boxes `body`.
pub(crate) fn boxed<B>(body: B) -> BoxedBody
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<StdError>,
{
    body.map_err(|e| Status::from_error(e.into()))
        .boxed_unsync()
}

/// Whether the call `request` to `path` stays on this node (module docs), with the request to
/// serve or forward (its body replayed when it was read).
///
/// # Errors
/// The request body could not be read (it is gone: the call cannot be served anywhere).
pub(crate) async fn stays_here(
    request: http::Request<BoxedBody>,
    path: &str,
    data: Option<&DataServices>,
) -> Result<(http::Request<BoxedBody>, bool), Status> {
    let Some(data) =
        data.filter(|_| [GET, GET_MANY, EXECUTE, GET_MORE, KILL_CURSOR].contains(&path))
    else {
        return Ok((request, false));
    };
    let (parts, body) = request.into_parts();
    let bytes = Limited::new(body, MAX_PEEK)
        .collect()
        .await
        .map_err(|e| Status::invalid_argument(format!("request body unreadable: {e}")))?
        .to_bytes();
    let here = message(&bytes).is_some_and(|m| serves(path, m, data));
    let body = Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync();
    Ok((http::Request::from_parts(parts, body), here))
}

/// The message of a single uncompressed gRPC frame (anything else is forwarded unread).
fn message(frame: &[u8]) -> Option<&[u8]> {
    let (&[0, a, b, c, d], rest) = frame.split_first_chunk::<5>()? else {
        return None;
    };
    let len = usize::try_from(u32::from_be_bytes([a, b, c, d])).ok()?;
    (rest.len() == len).then_some(rest)
}

/// Whether the call to `path` with `message` stays here.
fn serves(path: &str, message: &[u8], data: &DataServices) -> bool {
    let replica_level = |c: Option<&pb::ReadConsistency>, txn: Option<&String>| {
        txn.is_none_or(String::is_empty)
            && c.is_some_and(|c| {
                !matches!(
                    pb::ReadConsistencyLevel::try_from(c.level),
                    Ok(pb::ReadConsistencyLevel::Unspecified
                        | pb::ReadConsistencyLevel::Linearizable)
                        | Err(_)
                )
            })
    };
    match path {
        GET => pb::GetRequest::decode(message)
            .is_ok_and(|r| replica_level(r.consistency.as_ref(), r.txn_id.as_ref())),
        GET_MANY => pb::GetManyRequest::decode(message)
            .is_ok_and(|r| replica_level(r.consistency.as_ref(), r.txn_id.as_ref())),
        EXECUTE => pb::ExecuteRequest::decode(message).is_ok_and(|r| {
            replica_level(
                r.options.as_ref().and_then(|o| o.consistency.as_ref()),
                r.txn_id.as_ref(),
            )
        }),
        GET_MORE => {
            pb::GetMoreRequest::decode(message).is_ok_and(|r| data.holds_cursor(&r.cursor_id))
        }
        KILL_CURSOR => {
            pb::KillCursorRequest::decode(message).is_ok_and(|r| data.holds_cursor(&r.cursor_id))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(m: &impl Message) -> Vec<u8> {
        let body = m.encode_to_vec();
        let mut out = vec![0];
        out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn fr_con_001_frame_of_one_uncompressed_message_only() {
        let get = pb::GetRequest {
            database: "shop".into(),
            ..pb::GetRequest::default()
        };
        let f = frame(&get);
        assert_eq!(message(&f), Some(&f[5..]));
        let mut compressed = f.clone();
        compressed[0] = 1;
        assert_eq!(message(&compressed), None);
        assert_eq!(message(&f[..f.len() - 1]), None);
        assert_eq!(message(&[0, 0]), None);
    }
}
