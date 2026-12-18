// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Google Cloud Storage destination (FR-BKP-004, PD-764, TC-BKP-008; backup-restore.md "Azure
//! Blob and GCS destinations").
//!
//! GCS JSON API v1 on [`super::remote`]:
//! - **Write**: up to the part size one `uploadType=media` upload; above it a resumable upload
//!   (session from `uploadType=resumable`, then chunks with `Content-Range`, 308 until the last).
//!   An object exists only once its upload completes, so `COMPLETE`, written last, stays the
//!   commit point of a backup; a failed resumable upload is cancelled (best effort). The
//!   session URI's path and query are sent to the configured endpoint: GCS issues it on the
//!   upload host, and emulators may name a host the node cannot resolve.
//! - **Read**: object metadata gives the size and generation; `alt=media` ranged reads carry
//!   `ifGenerationMatch`, so an object replaced while it is read fails.
//! - **List**: `objects.list` with `prefix`, `delimiter=/` and `pageToken`.
//! - **Auth**: a service-account key signs an assertion traded for a bearer token
//!   ([`rustegon_net::http::google`]), cached until 5 minutes before it expires; an emulator
//!   (`STORAGE_EMULATOR_HOST`, or a custom endpoint without credentials) gets no token.

use std::{
    io,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use http::Method;
use rustegon_common::Redacted;
use rustegon_net::http::{
    HttpResponse,
    google::{JWT_BEARER_GRANT, ServiceAccountKey, split_url},
    sigv4,
};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    Destination, ObjectReader, join_key,
    remote::{
        MAX_META_BODY, ObjectStoreSettings, Remote, WindowReader, range_body, read_credentials,
        read_part,
    },
    s3::S3Io,
    validate_key,
};
use crate::error::{BackupError, Result};

/// Default endpoint.
const DEFAULT_ENDPOINT: &str = "https://storage.googleapis.com";
/// `OAuth2` scope asked for.
const SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";
/// Objects per listing page.
const LIST_PAGE: &str = "1000";
/// A token is renewed this long before it expires.
const TOKEN_MARGIN: Duration = Duration::from_secs(300);

/// Where a `gs://` URL points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcsLocation {
    /// Bucket.
    pub bucket: String,
    /// Object name prefix without leading or trailing `/` (may be empty).
    pub prefix: String,
    /// `endpoint=` of the URL, overriding the settings.
    pub endpoint: Option<String>,
}

/// Bearer tokens of a service account.
struct Auth {
    key: ServiceAccountKey,
    login: Arc<Remote>,
    token_path: String,
    cached: Mutex<Option<(Redacted<Zeroizing<String>>, SystemTime)>>,
}

impl Auth {
    /// A valid bearer token, fetched when none is cached or it expires within the margin.
    fn token(&self) -> Result<Redacted<Zeroizing<String>>> {
        let now = self.login.http.io().clock.wall();
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((token, expires)) = cached.as_ref()
            && now + TOKEN_MARGIN < *expires
        {
            return Ok(token.clone());
        }
        let secs = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let bad = |why: String| {
            self.login.destination_error(
                "token",
                "",
                io::Error::new(io::ErrorKind::PermissionDenied, why),
            )
        };
        let assertion = Zeroizing::new(self.key.assertion(SCOPE, secs).map_err(bad)?);
        let body = Bytes::from(format!(
            "grant_type={}&assertion={}",
            sigv4::uri_encode_component(JWT_BEARER_GRANT),
            sigv4::uri_encode_component(&assertion)
        ));
        let (login, path) = (Arc::clone(&self.login), self.token_path.clone());
        let resp = self.login.call(
            "token",
            "",
            Arc::new(move || {
                login.request(
                    &Method::POST,
                    &path,
                    &[(
                        "content-type".to_owned(),
                        "application/x-www-form-urlencoded".to_owned(),
                    )],
                    body.clone(),
                )
            }),
            MAX_META_BODY,
        )?;
        let json: Option<Value> = serde_json::from_slice(&resp.body).ok();
        if !resp.status.is_success() {
            let code = json
                .as_ref()
                .and_then(|j| j.get("error"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            return Err(self.login.status_error(
                "token",
                &self.key.client_email,
                resp.status,
                &code,
                "",
            ));
        }
        let field = |name: &str| json.as_ref().and_then(|j| j.get(name)).cloned();
        let token = field("access_token")
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| bad("no access_token in the token answer".into()))?;
        let lifetime = field("expires_in").and_then(|v| v.as_u64()).unwrap_or(3600);
        let token = Redacted::new(Zeroizing::new(token));
        *cached = Some((token.clone(), now + Duration::from_secs(lifetime)));
        Ok(token)
    }
}

/// One request: method, path (encoded, without the endpoint's base path) and query, extra
/// headers, body, answer limit.
struct Call {
    method: Method,
    path: String,
    params: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Bytes,
    max_body: usize,
    /// The path is a whole path and query of its own (a resumable session URI).
    raw: bool,
}

impl Call {
    fn new(method: Method, path: String) -> Self {
        Self {
            method,
            path,
            params: Vec::new(),
            headers: Vec::new(),
            body: Bytes::new(),
            max_body: MAX_META_BODY,
            raw: false,
        }
    }

    fn param(mut self, name: &str, value: &str) -> Self {
        self.params.push((name.to_owned(), value.to_owned()));
        self
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn body(mut self, body: Bytes) -> Self {
        self.body = body;
        self
    }
}

/// State shared by the destination and its readers.
struct Client {
    remote: Arc<Remote>,
    bucket: String,
    auth: Option<Auth>,
}

impl Client {
    fn object_path(&self, name: &str) -> String {
        format!(
            "/storage/v1/b/{}/o/{}",
            sigv4::uri_encode_component(&self.bucket),
            sigv4::uri_encode_component(name)
        )
    }

    fn send(self: &Arc<Self>, op: &'static str, key: &str, call: Call) -> Result<HttpResponse> {
        let token = self.auth.as_ref().map(Auth::token).transpose()?;
        let remote = Arc::clone(&self.remote);
        let max_body = call.max_body;
        let call = Arc::new(call);
        self.remote.call(
            op,
            key,
            Arc::new(move || {
                let mut uri = if call.raw {
                    call.path.clone()
                } else {
                    format!("{}{}", remote.base_path, call.path)
                };
                let query = sigv4::canonical_query(&call.params);
                if !query.is_empty() {
                    uri.push(if uri.contains('?') { '&' } else { '?' });
                    uri.push_str(&query);
                }
                let mut headers = call.headers.clone();
                if let Some(t) = &token {
                    headers.push((
                        "authorization".to_owned(),
                        format!("Bearer {}", t.expose().as_str()),
                    ));
                }
                remote.request(&call.method, &uri, &headers, call.body.clone())
            }),
            max_body,
        )
    }

    /// Error for an unexpected status: `error.errors[0].reason` and `error.message`.
    fn status_error(&self, op: &'static str, key: &str, resp: &HttpResponse) -> BackupError {
        let json: Option<Value> = serde_json::from_slice(&resp.body).ok();
        let error = json.as_ref().and_then(|j| j.get("error"));
        let code = error
            .and_then(|e| e.pointer("/errors/0/reason"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let message = error
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        self.remote
            .status_error(op, key, resp.status, code, message)
    }

    fn json(&self, op: &'static str, key: &str, resp: &HttpResponse) -> Result<Value> {
        serde_json::from_slice(&resp.body).map_err(|_| {
            self.remote.destination_error(
                op,
                key,
                io::Error::new(io::ErrorKind::InvalidData, "the answer is not JSON"),
            )
        })
    }
}

/// A GCS destination (module docs).
pub struct GcsDestination {
    client: Arc<Client>,
    prefix: String,
    part_size: u64,
}

impl std::fmt::Debug for GcsDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsDestination")
            .field("destination", &self.client.remote.describe)
            .finish_non_exhaustive()
    }
}

impl GcsDestination {
    /// Opens the destination (no request is sent).
    ///
    /// # Errors
    /// [`BackupError::InvalidArgument`] for invalid settings, endpoint or key file, or no
    /// credentials towards the default endpoint; [`BackupError::Local`] for an unreadable key.
    pub fn open(
        location: &GcsLocation,
        settings: &ObjectStoreSettings,
        io: &S3Io,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        settings.validate("backup.gcs")?;
        let get = |name: &str| env(name).filter(|v| !v.is_empty());
        let emulator = get("STORAGE_EMULATOR_HOST").map(|h| {
            if h.contains("://") {
                h
            } else {
                format!("http://{h}")
            }
        });
        let custom = location
            .endpoint
            .clone()
            .or_else(|| settings.endpoint.clone())
            .or_else(|| emulator.clone());
        let endpoint = custom
            .clone()
            .unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned());
        let describe = join_key(&[&format!("gs://{}", location.bucket), &location.prefix]);
        let key_file = settings
            .credentials_file
            .clone()
            .or_else(|| get("GOOGLE_APPLICATION_CREDENTIALS").map(Into::into));
        let auth = match key_file {
            // The emulator convention: no authentication even if a key is around.
            Some(_) if emulator.is_some() && settings.credentials_file.is_none() => None,
            Some(path) => {
                let raw = read_credentials(io.fs.as_ref(), &path, "read GCS service-account key")?;
                let key = ServiceAccountKey::from_json(&raw, &path)
                    .map_err(|e| BackupError::InvalidArgument(format!("{describe}: {e}")))?;
                let (origin, token_path) = split_url(&key.token_uri).map_err(|e| {
                    BackupError::InvalidArgument(format!("{describe}: token_uri: {e}"))
                })?;
                let login =
                    Remote::open(&origin, settings, io, "rustegon-gcs-auth", describe.clone())?;
                Some(Auth {
                    key,
                    login: Arc::new(login),
                    token_path,
                    cached: Mutex::new(None),
                })
            }
            None if custom.is_some() => None,
            None => {
                return Err(BackupError::InvalidArgument(
                    "no GCS credentials: set backup.gcs.credentials_file or \
                     GOOGLE_APPLICATION_CREDENTIALS to a service-account key"
                        .into(),
                ));
            }
        };
        let remote = Remote::open(&endpoint, settings, io, "rustegon-gcs", describe)?;
        Ok(Self {
            client: Arc::new(Client {
                remote: Arc::new(remote),
                bucket: location.bucket.clone(),
                auth,
            }),
            prefix: location.prefix.clone(),
            part_size: settings.part_size(),
        })
    }

    fn full_key(&self, key: &str) -> String {
        join_key(&[&self.prefix, key])
    }

    /// Creates the bucket in `project` if it does not exist (tests and first-time setup).
    ///
    /// # Errors
    /// [`BackupError::Destination`].
    pub fn create_bucket(&self, project: &str) -> Result<()> {
        let resp = self.client.send(
            "create bucket",
            "",
            Call::new(Method::POST, "/storage/v1/b".into())
                .param("project", project)
                .header("content-type", "application/json")
                .body(Bytes::from(
                    serde_json::json!({ "name": self.client.bucket }).to_string(),
                )),
        )?;
        match resp.status.as_u16() {
            200 | 409 => Ok(()),
            _ => Err(self.client.status_error("create bucket", "", &resp)),
        }
    }

    /// Object metadata: `Some((size, generation))`, `None` when missing.
    fn head(&self, key: &str) -> Result<Option<(u64, Option<String>)>> {
        let resp = self.client.send(
            "head",
            key,
            Call::new(Method::GET, self.client.object_path(&self.full_key(key))),
        )?;
        match resp.status.as_u16() {
            200 => {
                let json = self.client.json("head", key, &resp)?;
                let text = |name: &str| json.get(name).and_then(Value::as_str).map(str::to_owned);
                let size = text("size").and_then(|s| s.parse().ok()).ok_or_else(|| {
                    self.client.remote.destination_error(
                        "head",
                        key,
                        io::Error::new(io::ErrorKind::InvalidData, "object metadata without size"),
                    )
                })?;
                Ok(Some((size, text("generation"))))
            }
            404 => Ok(None),
            _ => Err(self.client.status_error("head", key, &resp)),
        }
    }

    fn upload_path(&self) -> String {
        format!(
            "/upload/storage/v1/b/{}/o",
            sigv4::uri_encode_component(&self.client.bucket)
        )
    }

    fn put_resumable(&self, key: &str, size: u64, reader: &mut dyn io::Read) -> Result<()> {
        let resp = self.client.send(
            "put",
            key,
            Call::new(Method::POST, self.upload_path())
                .param("uploadType", "resumable")
                .param("name", &self.full_key(key))
                .header("x-upload-content-length", &size.to_string()),
        )?;
        if !resp.status.is_success() {
            return Err(self.client.status_error("put", key, &resp));
        }
        let session = resp
            .header("location")
            .and_then(|l| split_url(l).ok())
            .map(|(_, path)| path)
            .ok_or_else(|| {
                self.client.remote.destination_error(
                    "put",
                    key,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "resumable upload without Location",
                    ),
                )
            })?;
        let result = self.upload_chunks(key, &session, size, reader);
        if result.is_err() {
            let mut cancel = Call::new(Method::DELETE, session);
            cancel.raw = true;
            if let Err(e) = self.client.send("cancel upload", key, cancel) {
                tracing::warn!(destination = %self.client.remote.describe, key, error = %e,
                    "cancelling a failed resumable upload failed");
            }
        }
        result
    }

    fn upload_chunks(
        &self,
        key: &str,
        session: &str,
        size: u64,
        reader: &mut dyn io::Read,
    ) -> Result<()> {
        let err = |e| self.client.remote.destination_error("put", key, e);
        let mut offset = 0;
        while offset < size {
            let len = self.part_size.min(size - offset);
            let last = offset + len == size;
            let body = read_part(reader, len, last).map_err(err)?;
            let mut call = Call::new(Method::PUT, session.to_owned())
                .header(
                    "content-range",
                    &format!("bytes {offset}-{}/{size}", offset + len - 1),
                )
                .body(body);
            call.raw = true;
            let resp = self.client.send("put part", key, call)?;
            match resp.status.as_u16() {
                308 if !last => {}
                200 | 201 if last => return Ok(()),
                _ => return Err(self.client.status_error("put part", key, &resp)),
            }
            offset += len;
        }
        Ok(())
    }

    /// `objects.list` below the full `prefix`: (names, prefixes).
    fn list_raw(
        &self,
        op_key: &str,
        prefix: &str,
        delimiter: bool,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let path = format!(
            "/storage/v1/b/{}/o",
            sigv4::uri_encode_component(&self.client.bucket)
        );
        let (mut names, mut prefixes) = (Vec::new(), Vec::new());
        let mut token: Option<String> = None;
        loop {
            let mut call = Call::new(Method::GET, path.clone())
                .param("maxResults", LIST_PAGE)
                .param("prefix", prefix);
            if delimiter {
                call = call.param("delimiter", "/");
            }
            if let Some(t) = &token {
                call = call.param("pageToken", t);
            }
            let resp = self.client.send("list", op_key, call)?;
            if !resp.status.is_success() {
                return Err(self.client.status_error("list", op_key, &resp));
            }
            let json = self.client.json("list", op_key, &resp)?;
            if let Some(items) = json.get("items").and_then(Value::as_array) {
                names.extend(
                    items
                        .iter()
                        .filter_map(|i| i.get("name").and_then(Value::as_str))
                        .map(str::to_owned),
                );
            }
            if let Some(ps) = json.get("prefixes").and_then(Value::as_array) {
                prefixes.extend(ps.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            match json
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                Some(t) if Some(t) != token.as_deref() => token = Some(t.to_owned()),
                Some(_) => {
                    return Err(self.client.remote.destination_error(
                        "list",
                        op_key,
                        io::Error::new(io::ErrorKind::InvalidData, "page token did not advance"),
                    ));
                }
                None => return Ok((names, prefixes)),
            }
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<String> {
        if !prefix.is_empty() {
            validate_key(prefix)?;
        }
        let full = self.full_key(prefix);
        Ok(if full.is_empty() {
            full
        } else {
            format!("{full}/")
        })
    }
}

impl Drop for GcsDestination {
    fn drop(&mut self) {
        self.client.remote.http.clear_idle();
        if let Some(auth) = &self.client.auth {
            auth.login.http.clear_idle();
        }
    }
}

impl Destination for GcsDestination {
    fn describe(&self) -> String {
        self.client.remote.describe.clone()
    }

    fn put_reader(&self, key: &str, size: u64, reader: &mut dyn io::Read) -> Result<()> {
        validate_key(key)?;
        if size > self.part_size {
            return self.put_resumable(key, size, reader);
        }
        let body = read_part(reader, size, true)
            .map_err(|e| self.client.remote.destination_error("put", key, e))?;
        let resp = self.client.send(
            "put",
            key,
            Call::new(Method::POST, self.upload_path())
                .param("uploadType", "media")
                .param("name", &self.full_key(key))
                .header("content-type", "application/octet-stream")
                .body(body),
        )?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(self.client.status_error("put", key, &resp))
        }
    }

    fn open(&self, key: &str) -> Result<Box<dyn ObjectReader>> {
        validate_key(key)?;
        let Some((size, generation)) = self.head(key)? else {
            return Err(BackupError::ObjectNotFound {
                key: key.to_owned(),
                destination: self.describe(),
            });
        };
        let client = Arc::clone(&self.client);
        let (path, name) = (self.client.object_path(&self.full_key(key)), key.to_owned());
        let runtime = self.client.remote.runtime();
        let fetch = move |start: u64, end: u64| -> Result<Bytes> {
            // The runtime outlives the destination while a reader is open.
            let _runtime = &runtime;
            let mut call = Call::new(Method::GET, path.clone())
                .param("alt", "media")
                .header("range", &format!("bytes={start}-{}", end - 1));
            if let Some(g) = &generation {
                call = call.param("ifGenerationMatch", g);
            }
            call.max_body = usize::try_from(size).unwrap_or(usize::MAX);
            let resp = client.send("read", &name, call)?;
            if resp.status.as_u16() == 412 {
                return Err(client.remote.destination_error(
                    "read",
                    &name,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "object changed while it was being read",
                    ),
                ));
            }
            range_body(&resp, start, end).ok_or_else(|| client.status_error("read", &name, &resp))
        };
        Ok(Box::new(WindowReader {
            fetch: Box::new(fetch),
            size,
            key: key.to_owned(),
            remote: Arc::clone(&self.client.remote),
            window: Mutex::new(None),
        }))
    }

    fn size(&self, key: &str) -> Result<Option<u64>> {
        validate_key(key)?;
        Ok(self.head(key)?.map(|(s, _)| s))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let full = self.list_prefix(prefix)?;
        let root = self.list_prefix("")?;
        let (names, _) = self.list_raw(prefix, &full, false)?;
        let mut keys: Vec<String> = names
            .into_iter()
            .filter_map(|k| {
                let rel = k.strip_prefix(&root)?;
                validate_key(rel).ok()?;
                Some(rel.to_owned())
            })
            .collect();
        keys.sort();
        keys.dedup();
        Ok(keys)
    }

    fn list_children(&self, prefix: &str) -> Result<Vec<String>> {
        let full = self.list_prefix(prefix)?;
        let (names, prefixes) = self.list_raw(prefix, &full, true)?;
        let mut out: Vec<String> = names
            .iter()
            .chain(&prefixes)
            .filter_map(|k| {
                let name = k.strip_prefix(&full)?.trim_end_matches('/');
                (!name.contains('/') && validate_key(name).is_ok()).then(|| name.to_owned())
            })
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn delete(&self, key: &str) -> Result<()> {
        validate_key(key)?;
        let resp = self.client.send(
            "delete",
            key,
            Call::new(Method::DELETE, self.client.object_path(&self.full_key(key))),
        )?;
        match resp.status.as_u16() {
            200 | 204 | 404 => Ok(()),
            _ => Err(self.client.status_error("delete", key, &resp)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io() -> S3Io {
        S3Io::production(Arc::new(rustegon_sim::SimFileSystem::new()))
    }

    fn location(endpoint: Option<&str>) -> GcsLocation {
        GcsLocation {
            bucket: "bkt".into(),
            prefix: "p".into(),
            endpoint: endpoint.map(str::to_owned),
        }
    }

    /// The default endpoint needs credentials; an emulator or custom endpoint does not; object
    /// names are encoded as one path segment.
    #[test]
    fn tc_bkp_008_credentials_and_endpoints() {
        let s = ObjectStoreSettings::default();
        let e = GcsDestination::open(&location(None), &s, &io(), &|_| None).unwrap_err();
        assert!(e.to_string().contains("no GCS credentials"), "{e}");
        let d = GcsDestination::open(&location(None), &s, &io(), &|n| {
            (n == "STORAGE_EMULATOR_HOST").then(|| "127.0.0.1:9".to_owned())
        })
        .unwrap();
        assert!(d.client.auth.is_none());
        assert_eq!(d.client.remote.host_header, "127.0.0.1:9");
        assert_eq!(
            d.client.object_path("p/backups/x"),
            "/storage/v1/b/bkt/o/p%2Fbackups%2Fx"
        );
        let d = GcsDestination::open(&location(Some("http://127.0.0.1:9")), &s, &io(), &|_| None)
            .unwrap();
        assert!(d.client.auth.is_none());
        assert_eq!(d.describe(), "gs://bkt/p");
    }
}
