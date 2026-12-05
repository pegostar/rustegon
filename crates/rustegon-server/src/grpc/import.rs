// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! gRPC adapter of [`crate::services::ImportService`] (FR-BLK-002, bulk-import.md §7): the
//! first message carries the header, every later one a batch of `RDoc` documents. A pump task
//! forwards the batches to the service's channel; the end of the client stream closes it, a
//! transport error or a malformed message is forwarded as an error item, which undoes the
//! import.

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::rdoc;
use rustegon_proto::v1::{self as pb, import_request, import_service_server};
use tonic::{Request, Response, Status, Streaming};

use super::{
    ast::create_index_from_proto,
    data::DataGrpc,
    metadata::{context_from_request, respond, status_of},
    schema::{options_from_proto, validator_from_proto},
};
use crate::services::{ImportHeader, ImportMode, import_channel};

/// `rustegon.v1.ImportService` over the data services.
#[derive(Debug, Clone)]
pub struct ImportGrpc(pub(crate) DataGrpc);

fn malformed(msg: &str) -> Error {
    Error::new(ErrorCode::InvalidArgument, msg).with_detail("field", "msg")
}

fn header_from_proto(h: pb::ImportHeader) -> Result<ImportHeader, Error> {
    let target = pb::ImportTarget::try_from(h.target).map_err(|_| {
        Error::new(ErrorCode::InvalidArgument, "unknown import target")
            .with_detail("field", "target")
    })?;
    let mode = match target {
        pb::ImportTarget::Unspecified | pb::ImportTarget::Create => {
            let spec = h.spec.unwrap_or_default();
            ImportMode::Create {
                options: options_from_proto(&spec.options)?,
                validator: spec
                    .validator
                    .as_ref()
                    .map(validator_from_proto)
                    .transpose()?,
                indexes: spec
                    .indexes
                    .iter()
                    .map(create_index_from_proto)
                    .collect::<Result<_, _>>()?,
            }
        }
        pb::ImportTarget::ReplaceEmpty => {
            if h.spec.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "REPLACE_EMPTY keeps the target's spec; send none",
                )
                .with_detail("field", "spec"));
            }
            ImportMode::ReplaceEmpty
        }
    };
    Ok(ImportHeader {
        database: h.database,
        collection: h.collection,
        mode,
        generate_ids: h.generate_ids,
        skip_validation: h.skip_validation,
    })
}

#[tonic::async_trait]
impl import_service_server::ImportService for ImportGrpc {
    async fn import(
        &self,
        request: Request<Streaming<pb::ImportRequest>>,
    ) -> Result<Response<pb::ImportResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let trace_id = ctx.trace_id_hex();
        let svc = self.0.data()?.import.clone();
        let mut stream = request.into_inner();
        let result = async {
            let header = match stream.message().await {
                Ok(Some(pb::ImportRequest {
                    msg: Some(import_request::Msg::Header(h)),
                })) => header_from_proto(h)?,
                Ok(_) => return Err(malformed("the first message must carry the header")),
                Err(status) => {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        format!("the request stream failed: {}", status.message()),
                    ));
                }
            };
            let (tx, rx) = import_channel();
            // The pump ends when the client finished (closing the channel ends the import's
            // input), on a transport error or a malformed message (forwarded as an error
            // item, which undoes the import), or when the service dropped the receiver.
            tokio::spawn(async move {
                loop {
                    let item = match stream.message().await {
                        Ok(None) => break,
                        Ok(Some(pb::ImportRequest {
                            msg: Some(import_request::Msg::Batch(b)),
                        })) => b
                            .documents
                            .iter()
                            .map(|bytes| {
                                rdoc::decode(bytes)
                                    .map_err(|e| Error::from(e).with_detail("field", "documents"))
                            })
                            .collect::<Result<Vec<_>, Error>>(),
                        Ok(Some(_)) => Err(malformed(
                            "every message after the first must carry a batch",
                        )),
                        Err(status) => Err(Error::new(
                            ErrorCode::Cancelled,
                            format!("the request stream failed: {}", status.message()),
                        )),
                    };
                    let stop = item.is_err();
                    if tx.send(item).await.is_err() || stop {
                        break;
                    }
                }
            });
            svc.import(&ctx, header, rx).await
        }
        .await;
        match result {
            Ok(s) => Ok(respond(
                pb::ImportResponse {
                    documents: s.documents,
                    bytes: s.bytes,
                    visible_at: Some(pb::HlcTimestamp {
                        wall_ns: s.visible_at_wall_ns,
                        logical: s.visible_at_logical,
                    }),
                },
                self.0.trailers(&ctx),
            )),
            Err(e) => Err(status_of(&e, &trace_id)),
        }
    }
}
