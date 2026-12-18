// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! What the Azure Blob and GCS destinations share (PD-764, backup-restore.md "Azure Blob and
//! GCS destinations"): the settings shape of `[backup.azure]` and `[backup.gcs]`, the HTTP
//! client of one endpoint (private runtime, TLS, retries from [`rustegon_net::http`], as for
//! S3), small-file reading for credentials, and the ranged reader with one read-ahead window.

use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::Full;
use rustegon_net::{
    TlsMinVersion,
    http::{
        HttpClient, HttpIo, HttpOptions, HttpResponse, HttpRuntime, Origin, google::split_url,
        transient_status,
    },
};
use rustegon_sim_api::{FileSystem, OpenMode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{ObjectReader, s3::S3Io};
use crate::error::{BackupError, Result};

/// Read-ahead of ranged reads (as for S3).
const READ_AHEAD: u64 = 8 << 20;
/// Body limit of answers that are not object data.
pub(crate) const MAX_META_BODY: usize = 16 << 20;
/// Largest credentials file.
const MAX_CREDENTIALS_FILE: u64 = 64 << 10;

/// `[backup.azure]` and `[backup.gcs]` (backup-restore.md; PD-764).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObjectStoreSettings {
    /// Credentials file (Azure: `{"account_key"}` or `{"sas_token"}`; GCS: a service-account
    /// JSON key); `None` = the environment.
    pub credentials_file: Option<PathBuf>,
    /// Endpoint `http(s)://host[:port][/path]`; the URL's `endpoint=` overrides it.
    pub endpoint: Option<String>,
    /// PEM CA bundle replacing the operating-system roots.
    pub ca_file: Option<PathBuf>,
    /// Block (Azure) or chunk (GCS) size in MiB (1–512); objects up to it are one request.
    pub part_size_mib: u32,
    /// Attempts per request for transient failures; 1–20.
    pub max_attempts: u32,
    /// TCP + TLS connect timeout (seconds).
    pub connect_timeout_secs: u64,
    /// Timeout of one request including its body (seconds).
    pub request_timeout_secs: u64,
}

impl Default for ObjectStoreSettings {
    fn default() -> Self {
        Self {
            credentials_file: None,
            endpoint: None,
            ca_file: None,
            part_size_mib: 16,
            max_attempts: 5,
            connect_timeout_secs: 10,
            request_timeout_secs: 300,
        }
    }
}

impl ObjectStoreSettings {
    /// Checks the bounds; `section` names the table in messages (`backup.azure`).
    ///
    /// # Errors
    /// [`BackupError::InvalidArgument`] naming the setting.
    pub fn validate(&self, section: &str) -> Result<()> {
        let bad = |what: &str| Err(BackupError::InvalidArgument(format!("{section}.{what}")));
        if !(1..=512).contains(&self.part_size_mib) {
            return bad("part_size_mib must be between 1 and 512");
        }
        if self.max_attempts == 0 || self.max_attempts > 20 {
            return bad("max_attempts must be between 1 and 20");
        }
        if self.connect_timeout_secs == 0 || self.request_timeout_secs == 0 {
            return bad("timeouts must be at least 1 second");
        }
        Ok(())
    }

    pub(crate) fn part_size(&self) -> u64 {
        u64::from(self.part_size_mib) << 20
    }
}

/// Reads a small credentials file; `what` names it in messages (never its content).
pub(crate) fn read_credentials(
    fs: &dyn FileSystem,
    path: &Path,
    what: &'static str,
) -> Result<Zeroizing<Vec<u8>>> {
    let file = fs
        .open(path, OpenMode::Read)
        .map_err(|e| BackupError::local(what, path, e))?;
    let size = file.size().map_err(|e| BackupError::local(what, path, e))?;
    if size > MAX_CREDENTIALS_FILE {
        return Err(BackupError::InvalidArgument(format!(
            "{} is larger than 64 KiB",
            path.display()
        )));
    }
    let len = usize::try_from(size)
        .map_err(|_| BackupError::InvalidArgument(format!("{} too large", path.display())))?;
    let mut buf = Zeroizing::new(vec![0u8; len]);
    file.read_exact_at(&mut buf, 0)
        .map_err(|e| BackupError::local(what, path, e))?;
    Ok(buf)
}

/// A request-building closure, called once per attempt.
pub(crate) type Build = Arc<dyn Fn() -> io::Result<http::Request<Full<Bytes>>> + Send + Sync>;

/// The HTTP side of one destination: client of the endpoint and its runtime.
pub(crate) struct Remote {
    // Field order: the client is dropped before the runtime that drives it.
    pub(crate) http: HttpClient,
    runtime: Arc<HttpRuntime>,
    /// `Host` header.
    pub(crate) host_header: String,
    /// Path of the endpoint (`""` or `/devstoreaccount1`), prepended to every request path.
    pub(crate) base_path: String,
    /// `azure://…` / `gs://…` for messages.
    pub(crate) describe: String,
}

impl Remote {
    /// A client of `endpoint` (`http(s)://host[:port][/path]`); `name` names the runtime.
    pub(crate) fn open(
        endpoint: &str,
        settings: &ObjectStoreSettings,
        io: &S3Io,
        name: &str,
        describe: String,
    ) -> Result<Self> {
        let bad = |why: String| BackupError::InvalidArgument(format!("{describe}: {why}"));
        let (origin_text, path) =
            split_url(endpoint).map_err(|e| bad(format!("endpoint {endpoint:?}: {e}")))?;
        let origin =
            Origin::parse(&origin_text).map_err(|e| bad(format!("endpoint {endpoint:?}: {e}")))?;
        let base_path = path.trim_end_matches('/').to_owned();
        let tls = if origin.https {
            Some(
                rustegon_net::http::client_tls_config(
                    settings.ca_file.as_deref(),
                    io.fs.as_ref(),
                    &io.clock,
                    TlsMinVersion::Tls12,
                )
                .map_err(|e| bad(format!("TLS: {e}")))?,
            )
        } else {
            tracing::warn!(endpoint, destination = %describe,
                "backup destination uses plain HTTP: backups and credentials travel unencrypted");
            None
        };
        let runtime = Arc::new(
            HttpRuntime::new(name)
                .map_err(|e| BackupError::Internal(format!("{name} runtime: {e}")))?,
        );
        let host_header = origin.host_header();
        let http = HttpClient::new(
            &runtime,
            origin,
            tls,
            HttpIo {
                network: Arc::clone(&io.network),
                clock: Arc::clone(&io.clock),
                rng: Arc::clone(&io.rng),
            },
            HttpOptions {
                max_attempts: settings.max_attempts,
                connect_timeout: Duration::from_secs(settings.connect_timeout_secs),
                request_timeout: Duration::from_secs(settings.request_timeout_secs),
            },
            describe.clone(),
        )
        .map_err(|e| bad(format!("endpoint: {e}")))?;
        Ok(Self {
            http,
            runtime,
            host_header,
            base_path,
            describe,
        })
    }

    pub(crate) fn destination_error(
        &self,
        op: &'static str,
        key: &str,
        source: io::Error,
    ) -> BackupError {
        BackupError::Destination {
            destination: self.describe.clone(),
            op,
            key: key.to_owned(),
            source,
        }
    }

    /// Error for an unexpected status with the service's `code` and `message` (never
    /// credentials; the message is cut at 200 bytes).
    pub(crate) fn status_error(
        &self,
        op: &'static str,
        key: &str,
        status: StatusCode,
        code: &str,
        message: &str,
    ) -> BackupError {
        let mut message = message.to_owned();
        message.truncate(message.floor_char_boundary(200));
        let kind = match status.as_u16() {
            401 | 403 => io::ErrorKind::PermissionDenied,
            404 => io::ErrorKind::NotFound,
            400 | 405 | 411 | 412 | 416 => io::ErrorKind::InvalidInput,
            507 => io::ErrorKind::StorageFull,
            _ => io::ErrorKind::Other,
        };
        let text = match (code.is_empty(), message.is_empty()) {
            (true, true) => format!("HTTP {status}"),
            (true, false) => format!("HTTP {status}: {message}"),
            (false, true) => format!("HTTP {status}: {code}"),
            (false, false) => format!("HTTP {status}: {code}: {message}"),
        };
        self.destination_error(op, key, io::Error::new(kind, text))
    }

    /// A request to `path_and_query` (already encoded, base path included) with `headers`.
    pub(crate) fn request(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &[(String, String)],
        body: Bytes,
    ) -> io::Result<http::Request<Full<Bytes>>> {
        let mut builder = http::Request::builder()
            .method(method.clone())
            .uri(path_and_query)
            .header("host", self.host_header.as_str())
            .header(
                "user-agent",
                concat!("rustegon/", env!("CARGO_PKG_VERSION")),
            );
        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if matches!(*method, Method::PUT | Method::POST) {
            builder = builder.header("content-length", body.len().to_string());
        }
        builder
            .body(Full::new(body))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
    }

    /// Sends what `build` makes, with retries, from a synchronous caller.
    pub(crate) fn call(
        self: &Arc<Self>,
        op: &'static str,
        key: &str,
        build: Build,
        max_body: usize,
    ) -> Result<HttpResponse> {
        let remote = Arc::clone(self);
        self.http
            .run(async move {
                remote
                    .http
                    .execute(&*build, max_body, &transient_status)
                    .await
            })
            .map_err(|e| BackupError::Internal(format!("{}: {e}", self.describe)))?
            .map_err(|e| self.destination_error(op, key, e))
    }

    /// Keeps the runtime alive for readers that outlive the destination.
    pub(crate) fn runtime(&self) -> Arc<HttpRuntime> {
        Arc::clone(&self.runtime)
    }
}

/// Reads exactly `len` bytes of `reader`; with `last`, also checks that nothing follows.
pub(crate) fn read_part(reader: &mut dyn io::Read, len: u64, last: bool) -> io::Result<Bytes> {
    let len = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "part too large"))?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "source yielded fewer bytes than declared",
            )
        } else {
            e
        }
    })?;
    if last {
        let mut probe = [0u8; 1];
        if reader.read(&mut probe)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source yielded more bytes than declared",
            ));
        }
    }
    Ok(Bytes::from(buf))
}

/// Fetches bytes `[start, end)` of one object.
pub(crate) type Fetch = Box<dyn Fn(u64, u64) -> Result<Bytes> + Send + Sync>;

/// A ranged reader with a single read-ahead window over a [`Fetch`].
pub(crate) struct WindowReader {
    pub(crate) fetch: Fetch,
    pub(crate) size: u64,
    pub(crate) key: String,
    pub(crate) remote: Arc<Remote>,
    pub(crate) window: Mutex<Option<(u64, Bytes)>>,
}

impl ObjectReader for WindowReader {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        let len = buf.len() as u64;
        let end = offset
            .checked_add(len)
            .filter(|e| *e <= self.size)
            .ok_or_else(|| {
                self.remote.destination_error(
                    "read",
                    &self.key,
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "read past the end of the object",
                    ),
                )
            })?;
        if len == 0 {
            return Ok(());
        }
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let hit = window.as_ref().and_then(|(start, data)| {
            let from = usize::try_from(offset.checked_sub(*start)?).ok()?;
            let to = from.checked_add(buf.len())?;
            data.get(from..to)
        });
        if let Some(bytes) = hit {
            buf.copy_from_slice(bytes);
            return Ok(());
        }
        let fetch_end = self
            .size
            .min(offset.saturating_add(len.max(READ_AHEAD)))
            .max(end);
        let data = (self.fetch)(offset, fetch_end)?;
        let want = usize::try_from(fetch_end - offset).unwrap_or(usize::MAX);
        if data.len() != want {
            return Err(self.remote.destination_error(
                "read",
                &self.key,
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("ranged read returned {} of {want} bytes", data.len()),
                ),
            ));
        }
        buf.copy_from_slice(&data[..buf.len()]);
        *window = Some((offset, data));
        Ok(())
    }
}

/// The body of a ranged GET: a 206 as is, a 200 (range ignored) sliced.
pub(crate) fn range_body(resp: &HttpResponse, start: u64, end: u64) -> Option<Bytes> {
    match resp.status.as_u16() {
        206 => Some(resp.body.clone()),
        200 => {
            let s = usize::try_from(start).ok()?;
            let e = usize::try_from(end).ok()?;
            resp.body.get(s..e).map(|_| resp.body.slice(s..e))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pd_764_settings_bounds() {
        ObjectStoreSettings::default()
            .validate("backup.gcs")
            .unwrap();
        for bad in [
            ObjectStoreSettings {
                part_size_mib: 0,
                ..Default::default()
            },
            ObjectStoreSettings {
                part_size_mib: 513,
                ..Default::default()
            },
            ObjectStoreSettings {
                max_attempts: 0,
                ..Default::default()
            },
            ObjectStoreSettings {
                request_timeout_secs: 0,
                ..Default::default()
            },
        ] {
            let e = bad.validate("backup.azure").unwrap_err().to_string();
            assert!(e.contains("backup.azure."), "{e}");
        }
    }

    #[test]
    fn pd_764_read_part_checks_the_declared_size() {
        let mut short: &[u8] = b"abc";
        assert!(read_part(&mut short, 4, true).is_err());
        let mut long: &[u8] = b"abcde";
        assert!(read_part(&mut long, 4, true).is_err());
        let mut exact: &[u8] = b"abcd";
        assert_eq!(&read_part(&mut exact, 4, true).unwrap()[..], b"abcd");
    }
}
