// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The target's client of a source cluster (ADR-049 point 10): TLS verified against the CA
//! stored in the stream record, the stream's API key in `authorization`.

use std::{net::SocketAddr, sync::Arc};

use hyper_util::rt::TokioIo;
use rustegon_common::{Error, ErrorCode, Redacted};
use rustegon_engine::embedded::StreamRecord;
use rustegon_net::{
    TlsContext, TlsMinVersion, TrustAnchors, rustls::pki_types::ServerName,
    tokio_rustls::TlsConnector,
};
use rustegon_proto::v1::{self as pb, xdc_service_client::XdcServiceClient};
use rustegon_sim_api::{Clock, Connection, Network};
use tonic::{
    Request, Status,
    metadata::{Ascii, MetadataValue},
    service::{Interceptor, interceptor::InterceptedService},
    transport::{Channel, Endpoint},
};

/// Adds the stream's API key to every call.
#[derive(Clone)]
struct ApiKey(Redacted<MetadataValue<Ascii>>);

impl Interceptor for ApiKey {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        request
            .metadata_mut()
            .insert("authorization", self.0.expose().clone());
        Ok(request)
    }
}

/// A connection to a stream's source cluster.
#[derive(Clone)]
pub struct SourceClient {
    inner: XdcServiceClient<InterceptedService<Channel, ApiKey>>,
}

impl std::fmt::Debug for SourceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceClient").finish_non_exhaustive()
    }
}

/// A source's refusal as an [`Error`]: the codes the job acts on keep their meaning
/// (`RGN-2007` the history hold is gone, `RGN-2009` refused, `RGN-1030` not found,
/// `RGN-4001`/`RGN-4002` authentication); anything else is a retryable `Unavailable`.
#[must_use]
pub fn source_error(status: &Status) -> Error {
    let detail = rustegon_proto::status::error_detail_of(status);
    let code = match detail.as_ref().map(|d| d.code) {
        Some(2007) => ErrorCode::ReadTimestampTooOld,
        Some(2009) => ErrorCode::PreconditionFailed,
        Some(1030) => ErrorCode::NotFound,
        Some(4001) => ErrorCode::Unauthenticated,
        Some(4002) => ErrorCode::PermissionDenied,
        _ => ErrorCode::Unavailable,
    };
    Error::new(code, format!("XDC source: {}", status.message()))
}

impl SourceClient {
    /// Connects to the first reachable address of `record`'s source.
    ///
    /// # Errors
    /// `RGN-1001` for an unusable CA, server name, address or API key; `Unavailable` when no
    /// address answers.
    pub async fn connect(
        record: &StreamRecord,
        network: Arc<dyn Network>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, Error> {
        let invalid = |what: &str, e: &dyn std::fmt::Display| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("XDC stream {}: {what}: {e}", record.name),
            )
        };
        let anchors = TrustAnchors::from_pem(record.source_ca_pem.as_bytes(), "xdc source CA")
            .map_err(|e| invalid("source CA", &e))?;
        let mut config = TlsContext::new(clock, TlsMinVersion::Tls13)
            .client_config(&anchors, None)
            .map_err(|e| invalid("TLS", &e))?;
        config.alpn_protocols = vec![b"h2".to_vec()];
        let config = Arc::new(config);
        let server_name = ServerName::try_from(record.source_server_name.clone())
            .map_err(|e| invalid("source server name", &e))?;
        let key: MetadataValue<Ascii> = format!("ApiKey {}", record.source_api_key.expose())
            .parse()
            .map_err(|e| invalid("API key", &e))?;
        let mut last = None;
        // Each address is `host:port` (DEC-050 (3)): a malformed one stops the stream, a name
        // that does not resolve now is tried again at the next step like an unreachable one.
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for text in &record.source_addresses {
            let port_ok = text
                .rsplit_once(':')
                .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
            if !port_ok {
                return Err(invalid(
                    "source address",
                    &format!("{text}: expected host:port"),
                ));
            }
            match network.resolve(text).await {
                Ok(found) => addrs.extend(found),
                Err(e) => last = Some(format!("{text}: {e}")),
            }
        }
        for addr in addrs {
            let (config, name, net) = (
                Arc::clone(&config),
                server_name.clone(),
                Arc::clone(&network),
            );
            let connected = Endpoint::from_static("http://xdc-source")
                .connect_with_connector(tower::service_fn(move |_| {
                    let (tls, name, net) = (
                        TlsConnector::from(Arc::clone(&config)),
                        name.clone(),
                        Arc::clone(&net),
                    );
                    async move {
                        let conn: Box<dyn Connection> = net.connect(addr).await?;
                        let stream = tls.connect(name, conn).await?;
                        let io: Box<dyn Connection> = Box::new(stream);
                        Ok::<_, std::io::Error>(TokioIo::new(io))
                    }
                }))
                .await;
            match connected {
                Ok(channel) => {
                    return Ok(Self {
                        inner: XdcServiceClient::with_interceptor(
                            channel,
                            ApiKey(Redacted::new(key)),
                        )
                        .max_decoding_message_size(64 << 20),
                    });
                }
                Err(e) => last = Some(e.to_string()),
            }
        }
        Err(Error::new(
            ErrorCode::Unavailable,
            format!(
                "XDC stream {}: no source address answered: {}",
                record.name,
                last.unwrap_or_default()
            ),
        ))
    }

    /// `PullChanges`.
    ///
    /// # Errors
    /// [`source_error`] of the refusal.
    pub async fn pull(
        &self,
        request: pb::PullChangesRequest,
    ) -> Result<pb::PullChangesResponse, Error> {
        self.inner
            .clone()
            .pull_changes(request)
            .await
            .map(tonic::Response::into_inner)
            .map_err(|s| source_error(&s))
    }

    /// `ReleaseSource`.
    ///
    /// # Errors
    /// [`source_error`] of the refusal.
    pub async fn release(&self, stream_id: &str, database: &str) -> Result<bool, Error> {
        self.inner
            .clone()
            .release_source(pb::ReleaseSourceRequest {
                stream_id: stream_id.to_owned(),
                database: database.to_owned(),
            })
            .await
            .map(|r| r.into_inner().released)
            .map_err(|s| source_error(&s))
    }
}
