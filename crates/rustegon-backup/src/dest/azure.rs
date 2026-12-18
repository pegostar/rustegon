// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Azure Blob Storage destination (FR-BKP-004, PD-764, TC-BKP-007; backup-restore.md "Azure
//! Blob and GCS destinations").
//!
//! Blob service REST API, version `2021-08-06`, block blobs only, on [`super::remote`]:
//! - **Write**: up to the part size one `Put Blob`; above it `Put Block` × n then
//!   `Put Block List`. Uncommitted blocks are invisible, so an object appears only complete and
//!   `COMPLETE`, written last, stays the commit point of a backup. Blocks of a failed upload are
//!   left uncommitted (the service drops them after 7 days).
//! - **Read**: `Get Blob Properties` gives the size and `ETag`; ranged `Get Blob` reads send
//!   `x-ms-range` and `If-Match`, so a blob replaced while it is read fails instead of mixing
//!   two versions.
//! - **List**: `List Blobs` with `prefix`, `delimiter=/` and `marker` pages.
//! - **Auth**: Shared Key (HMAC-SHA256 of the canonical request with the account key) or a SAS
//!   token appended to every request. Neither ever reaches a log or a message.

use std::{
    fmt::Write as _,
    io,
    sync::{Arc, Mutex},
};

use base64::Engine as _;
use bytes::Bytes;
use hmac::{Hmac, KeyInit as _, Mac as _};
use http::Method;
use rustegon_common::Redacted;
use rustegon_net::http::{HttpResponse, sigv4};
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{
    Destination, ObjectReader, join_key,
    remote::{
        MAX_META_BODY, ObjectStoreSettings, Remote, WindowReader, range_body, read_credentials,
        read_part,
    },
    s3::{S3Io, xml},
    validate_key,
};
use crate::{
    error::{BackupError, Result},
    id::UtcTime,
};

/// REST API version sent with every request.
const API_VERSION: &str = "2021-08-06";
/// Most blocks of one blob (service limit).
const MAX_BLOCKS: u64 = 50_000;
/// Blobs per listing page (service maximum).
const LIST_PAGE: &str = "5000";

/// Where an `azure://` URL points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureLocation {
    /// Storage account.
    pub account: String,
    /// Container.
    pub container: String,
    /// Blob name prefix without leading or trailing `/` (may be empty).
    pub prefix: String,
    /// `endpoint=` of the URL, overriding the settings.
    pub endpoint: Option<String>,
}

/// How requests are authorised.
#[derive(Clone)]
pub enum AzureCredentials {
    /// Shared Key: the decoded account key.
    SharedKey(Redacted<Zeroizing<Vec<u8>>>),
    /// A SAS token (query string, without `?`).
    Sas(Redacted<Zeroizing<String>>),
}

impl std::fmt::Debug for AzureCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SharedKey(_) => "SharedKey(<redacted>)",
            Self::Sas(_) => "Sas(<redacted>)",
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFile {
    #[serde(default)]
    account_key: Option<String>,
    #[serde(default)]
    sas_token: Option<String>,
}

impl AzureCredentials {
    /// The credentials file of `settings`, else `AZURE_STORAGE_KEY`, else
    /// `AZURE_STORAGE_SAS_TOKEN`.
    ///
    /// # Errors
    /// [`BackupError::Local`] for an unreadable file; [`BackupError::InvalidArgument`] for a
    /// malformed one, a key that is not base64, or no credentials. Never quotes a secret.
    pub fn resolve(
        settings: &ObjectStoreSettings,
        fs: &dyn rustegon_sim_api::FileSystem,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let (key, sas) = if let Some(path) = &settings.credentials_file {
            let raw = read_credentials(fs, path, "read Azure credentials file")?;
            let file: CredentialsFile = serde_json::from_slice(&raw).map_err(|e| {
                BackupError::InvalidArgument(format!(
                    "Azure credentials file {} is not valid (line {}, column {}): expected \
                     account_key or sas_token",
                    path.display(),
                    e.line(),
                    e.column()
                ))
            })?;
            match (file.account_key, file.sas_token) {
                (Some(k), None) => (Some(Zeroizing::new(k)), None),
                (None, Some(s)) => (None, Some(Zeroizing::new(s))),
                _ => {
                    return Err(BackupError::InvalidArgument(format!(
                        "Azure credentials file {} needs exactly one of account_key and sas_token",
                        path.display()
                    )));
                }
            }
        } else {
            let get = |name: &str| env(name).filter(|v| !v.is_empty()).map(Zeroizing::new);
            (get("AZURE_STORAGE_KEY"), get("AZURE_STORAGE_SAS_TOKEN"))
        };
        if let Some(key) = key {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(key.trim().as_bytes())
                .map_err(|_| {
                    BackupError::InvalidArgument("the Azure account key is not base64".into())
                })?;
            return Ok(Self::SharedKey(Redacted::new(Zeroizing::new(bytes))));
        }
        if let Some(sas) = sas {
            let token = sas.trim().trim_start_matches('?').to_owned();
            if !token.is_empty() {
                return Ok(Self::Sas(Redacted::new(Zeroizing::new(token))));
            }
        }
        Err(BackupError::InvalidArgument(
            "no Azure credentials: set backup.azure.credentials_file or AZURE_STORAGE_KEY or \
             AZURE_STORAGE_SAS_TOKEN"
                .into(),
        ))
    }
}

/// The Shared Key string-to-sign (Blob service, version 2015-02-21 and later): verb, the
/// standard headers in their fixed order (`Content-Length` empty when 0, `Date` empty since
/// `x-ms-date` is sent), the `x-ms-*` headers sorted, then `/<account><path>` and the query
/// parameters as `\n<name>:<value>` sorted by name.
fn string_to_sign(
    method: &str,
    headers: &[(String, String)],
    content_length: usize,
    account: &str,
    path: &str,
    params: &[(String, String)],
) -> String {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v.as_str())
    };
    let length = if content_length == 0 {
        String::new()
    } else {
        content_length.to_string()
    };
    let mut out = format!(
        "{method}\n{}\n{}\n{length}\n{}\n{}\n\n{}\n{}\n{}\n{}\n{}\n",
        header("content-encoding"),
        header("content-language"),
        header("content-md5"),
        header("content-type"),
        header("if-modified-since"),
        header("if-match"),
        header("if-none-match"),
        header("if-unmodified-since"),
        header("range"),
    );
    let mut ms: Vec<(String, &str)> = headers
        .iter()
        .filter(|(n, _)| n.to_ascii_lowercase().starts_with("x-ms-"))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.trim()))
        .collect();
    ms.sort_unstable();
    for (n, v) in ms {
        let _ = writeln!(out, "{n}:{v}");
    }
    let _ = write!(out, "/{account}{path}");
    let mut query: Vec<(String, &str)> = params
        .iter()
        .map(|(n, v)| (n.to_ascii_lowercase(), v.as_str()))
        .collect();
    query.sort_unstable();
    for (n, v) in query {
        let _ = write!(out, "\n{n}:{v}");
    }
    out
}

/// One request: method, blob (full name; `None` for the container), query, extra headers,
/// body, answer limit.
struct Call {
    method: Method,
    blob: Option<String>,
    params: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Bytes,
    max_body: usize,
}

impl Call {
    fn new(method: Method, blob: Option<String>) -> Self {
        Self {
            method,
            blob,
            params: Vec::new(),
            headers: Vec::new(),
            body: Bytes::new(),
            max_body: MAX_META_BODY,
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
    account: String,
    container: String,
    credentials: AzureCredentials,
}

impl Client {
    /// The encoded request path of a full blob name (or the container).
    fn path(&self, blob: Option<&str>) -> String {
        let raw = match blob {
            Some(b) => format!("{}/{}/{b}", self.remote.base_path, self.container),
            None => format!("{}/{}", self.remote.base_path, self.container),
        };
        sigv4::uri_encode_path(&raw)
    }

    /// Builds one attempt (signed now: the date is part of the signature).
    fn build(&self, call: &Call) -> io::Result<http::Request<http_body_util::Full<Bytes>>> {
        let path = self.path(call.blob.as_deref());
        let date = UtcTime::from_system_time(self.remote.http.io().clock.wall())
            .map_err(|e| io::Error::other(e.to_string()))?
            .rfc1123();
        let mut headers = vec![
            ("x-ms-date".to_owned(), date),
            ("x-ms-version".to_owned(), API_VERSION.to_owned()),
        ];
        headers.extend(call.headers.iter().cloned());
        let mut query = sigv4::canonical_query(&call.params);
        match &self.credentials {
            AzureCredentials::SharedKey(key) => {
                let content_length = if matches!(call.method, Method::PUT | Method::POST) {
                    call.body.len()
                } else {
                    0
                };
                let sts = string_to_sign(
                    call.method.as_str(),
                    &headers,
                    content_length,
                    &self.account,
                    &path,
                    &call.params,
                );
                let mut mac = Hmac::<Sha256>::new_from_slice(key.expose())
                    .map_err(|_| io::Error::other("invalid Azure account key"))?;
                mac.update(sts.as_bytes());
                let signature =
                    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
                headers.push((
                    "authorization".to_owned(),
                    format!("SharedKey {}:{signature}", self.account),
                ));
            }
            AzureCredentials::Sas(token) => {
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(token.expose());
            }
        }
        let uri = if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        };
        self.remote
            .request(&call.method, &uri, &headers, call.body.clone())
    }

    fn send(self: &Arc<Self>, op: &'static str, key: &str, call: Call) -> Result<HttpResponse> {
        let client = Arc::clone(self);
        let max_body = call.max_body;
        let call = Arc::new(call);
        self.remote
            .call(op, key, Arc::new(move || client.build(&call)), max_body)
    }

    /// Error for an unexpected status (the service's code and message, from the body or the
    /// `x-ms-error-code` header of a body-less answer).
    fn status_error(&self, op: &'static str, key: &str, resp: &HttpResponse) -> BackupError {
        let body = std::str::from_utf8(&resp.body).unwrap_or("");
        let code = xml::first_text(body, "Code")
            .or_else(|| resp.header("x-ms-error-code").map(str::to_owned))
            .unwrap_or_default();
        let message = xml::first_text(body, "Message").unwrap_or_default();
        self.remote
            .status_error(op, key, resp.status, &code, &message)
    }
}

/// An Azure Blob destination (module docs).
pub struct AzureDestination {
    client: Arc<Client>,
    prefix: String,
    part_size: u64,
}

impl std::fmt::Debug for AzureDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureDestination")
            .field("destination", &self.client.remote.describe)
            .finish_non_exhaustive()
    }
}

impl AzureDestination {
    /// Opens the destination (no request is sent).
    ///
    /// # Errors
    /// [`BackupError::InvalidArgument`] for invalid settings, endpoint or missing credentials;
    /// [`BackupError::Local`] for an unreadable credentials file.
    pub fn open(
        location: &AzureLocation,
        settings: &ObjectStoreSettings,
        io: &S3Io,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        settings.validate("backup.azure")?;
        let credentials = AzureCredentials::resolve(settings, io.fs.as_ref(), env)?;
        let endpoint = location
            .endpoint
            .clone()
            .or_else(|| settings.endpoint.clone())
            .unwrap_or_else(|| format!("https://{}.blob.core.windows.net", location.account));
        let describe = join_key(&[
            &format!("azure://{}/{}", location.account, location.container),
            &location.prefix,
        ]);
        let remote = Remote::open(&endpoint, settings, io, "rustegon-azure", describe)?;
        Ok(Self {
            client: Arc::new(Client {
                remote: Arc::new(remote),
                account: location.account.clone(),
                container: location.container.clone(),
                credentials,
            }),
            prefix: location.prefix.clone(),
            part_size: settings.part_size(),
        })
    }

    fn full_key(&self, key: &str) -> String {
        join_key(&[&self.prefix, key])
    }

    /// Creates the container if it does not exist (tests and first-time setup).
    ///
    /// # Errors
    /// [`BackupError::Destination`].
    pub fn create_container(&self) -> Result<()> {
        let resp = self.client.send(
            "create container",
            "",
            Call::new(Method::PUT, None).param("restype", "container"),
        )?;
        let code = xml::first_text(std::str::from_utf8(&resp.body).unwrap_or(""), "Code");
        match (resp.status.as_u16(), code.as_deref()) {
            (201, _) | (409, Some("ContainerAlreadyExists")) => Ok(()),
            _ => Err(self.client.status_error("create container", "", &resp)),
        }
    }

    /// `Get Blob Properties`: `Some((size, etag))`, `None` when missing.
    fn head(&self, key: &str) -> Result<Option<(u64, Option<String>)>> {
        let resp = self.client.send(
            "head",
            key,
            Call::new(Method::HEAD, Some(self.full_key(key))),
        )?;
        match resp.status.as_u16() {
            200 => {
                let size = resp
                    .header("content-length")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| {
                        self.client.remote.destination_error(
                            "head",
                            key,
                            io::Error::new(io::ErrorKind::InvalidData, "no Content-Length"),
                        )
                    })?;
                Ok(Some((size, resp.header("etag").map(str::to_owned))))
            }
            404 => Ok(None),
            _ => Err(self.client.status_error("head", key, &resp)),
        }
    }

    fn put(&self, op: &'static str, key: &str, call: Call) -> Result<()> {
        let resp = self.client.send(op, key, call)?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(self.client.status_error(op, key, &resp))
        }
    }

    fn put_blocks(&self, key: &str, size: u64, reader: &mut dyn io::Read) -> Result<()> {
        let mib = 1u64 << 20;
        let block = self
            .part_size
            .max(size.div_ceil(MAX_BLOCKS).div_ceil(mib) * mib);
        let err = |e| self.client.remote.destination_error("put", key, e);
        let full = self.full_key(key);
        let mut ids = Vec::new();
        let mut offset = 0;
        while offset < size {
            let len = block.min(size - offset);
            let body = read_part(reader, len, offset + len == size).map_err(err)?;
            // Block ids must all have the same length within a blob.
            let id = base64::engine::general_purpose::STANDARD
                .encode(format!("rustegon-{:08}", ids.len()));
            self.put(
                "put block",
                key,
                Call::new(Method::PUT, Some(full.clone()))
                    .param("comp", "block")
                    .param("blockid", &id)
                    .body(body),
            )?;
            ids.push(id);
            offset += len;
        }
        let mut list = String::from(r#"<?xml version="1.0" encoding="utf-8"?><BlockList>"#);
        for id in &ids {
            let _ = write!(list, "<Latest>{id}</Latest>");
        }
        list.push_str("</BlockList>");
        self.put(
            "put block list",
            key,
            Call::new(Method::PUT, Some(full))
                .param("comp", "blocklist")
                .header("content-type", "application/xml")
                .body(Bytes::from(list)),
        )
    }

    /// `List Blobs` below the full `prefix`: (blob names, blob prefixes).
    fn list_raw(
        &self,
        op_key: &str,
        prefix: &str,
        delimiter: bool,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let (mut names, mut prefixes) = (Vec::new(), Vec::new());
        let mut marker: Option<String> = None;
        loop {
            let mut call = Call::new(Method::GET, None)
                .param("restype", "container")
                .param("comp", "list")
                .param("maxresults", LIST_PAGE)
                .param("prefix", prefix);
            if delimiter {
                call = call.param("delimiter", "/");
            }
            if let Some(m) = &marker {
                call = call.param("marker", m);
            }
            let resp = self.client.send("list", op_key, call)?;
            if !resp.status.is_success() {
                return Err(self.client.status_error("list", op_key, &resp));
            }
            let body = std::str::from_utf8(&resp.body).map_err(|_| {
                self.client.remote.destination_error(
                    "list",
                    op_key,
                    io::Error::new(io::ErrorKind::InvalidData, "listing is not UTF-8"),
                )
            })?;
            for blob in xml::elements(body, "Blob") {
                names.extend(xml::first_text(blob, "Name"));
            }
            for p in xml::elements(body, "BlobPrefix") {
                prefixes.extend(xml::first_text(p, "Name"));
            }
            match xml::first_text(body, "NextMarker").filter(|m| !m.is_empty()) {
                Some(m) if Some(&m) != marker.as_ref() => marker = Some(m),
                Some(_) => {
                    return Err(self.client.remote.destination_error(
                        "list",
                        op_key,
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "listing marker did not advance",
                        ),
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

impl Drop for AzureDestination {
    fn drop(&mut self) {
        self.client.remote.http.clear_idle();
    }
}

impl Destination for AzureDestination {
    fn describe(&self) -> String {
        self.client.remote.describe.clone()
    }

    fn put_reader(&self, key: &str, size: u64, reader: &mut dyn io::Read) -> Result<()> {
        validate_key(key)?;
        if size <= self.part_size {
            let body = read_part(reader, size, true)
                .map_err(|e| self.client.remote.destination_error("put", key, e))?;
            self.put(
                "put",
                key,
                Call::new(Method::PUT, Some(self.full_key(key)))
                    .header("x-ms-blob-type", "BlockBlob")
                    .body(body),
            )
        } else {
            self.put_blocks(key, size, reader)
        }
    }

    fn open(&self, key: &str) -> Result<Box<dyn ObjectReader>> {
        validate_key(key)?;
        let Some((size, etag)) = self.head(key)? else {
            return Err(BackupError::ObjectNotFound {
                key: key.to_owned(),
                destination: self.describe(),
            });
        };
        let (client, full, name) = (Arc::clone(&self.client), self.full_key(key), key.to_owned());
        let runtime = self.client.remote.runtime();
        let fetch = move |start: u64, end: u64| -> Result<Bytes> {
            // The runtime outlives the destination while a reader is open.
            let _runtime = &runtime;
            let mut call = Call::new(Method::GET, Some(full.clone()))
                .header("x-ms-range", &format!("bytes={start}-{}", end - 1));
            if let Some(etag) = &etag {
                call = call.header("if-match", etag);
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
            Call::new(Method::DELETE, Some(self.full_key(key))),
        )?;
        match resp.status.as_u16() {
            200 | 202 | 404 => Ok(()),
            _ => Err(self.client.status_error("delete", key, &resp)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(n: &str, v: &str) -> (String, String) {
        (n.to_owned(), v.to_owned())
    }

    /// The string-to-sign of a ranged read on Azurite (path-style: the account appears twice)
    /// and of a block upload, written out by hand from the service's documented rules.
    #[test]
    fn tc_bkp_007_shared_key_string_to_sign() {
        let headers = vec![
            pair("x-ms-date", "Sun, 06 Nov 1994 08:49:37 GMT"),
            pair("x-ms-version", API_VERSION),
            pair("x-ms-range", "bytes=0-9"),
            pair("if-match", "\"0x1\""),
        ];
        assert_eq!(
            string_to_sign(
                "GET",
                &headers,
                0,
                "devstoreaccount1",
                "/devstoreaccount1/c/p/a",
                &[]
            ),
            "GET\n\n\n\n\n\n\n\n\"0x1\"\n\n\n\n\
             x-ms-date:Sun, 06 Nov 1994 08:49:37 GMT\nx-ms-range:bytes=0-9\n\
             x-ms-version:2021-08-06\n/devstoreaccount1/devstoreaccount1/c/p/a"
        );
        let headers = vec![pair("x-ms-date", "D"), pair("x-ms-version", API_VERSION)];
        assert_eq!(
            string_to_sign(
                "PUT",
                &headers,
                5,
                "acct",
                "/c/k",
                &[pair("comp", "block"), pair("blockid", "AA==")]
            ),
            "PUT\n\n\n5\n\n\n\n\n\n\n\n\nx-ms-date:D\nx-ms-version:2021-08-06\n/acct/c/k\n\
             blockid:AA==\ncomp:block"
        );
    }

    #[test]
    fn tc_bkp_007_credentials_from_env_and_file() {
        let fs = rustegon_sim::SimFileSystem::new();
        let s = ObjectStoreSettings::default();
        let key = |name: &str| (name == "AZURE_STORAGE_KEY").then(|| "AAEC".to_owned());
        assert!(matches!(
            AzureCredentials::resolve(&s, &fs, &key).unwrap(),
            AzureCredentials::SharedKey(_)
        ));
        let sas =
            |name: &str| (name == "AZURE_STORAGE_SAS_TOKEN").then(|| "?sv=1&sig=x".to_owned());
        match AzureCredentials::resolve(&s, &fs, &sas).unwrap() {
            AzureCredentials::Sas(t) => assert_eq!(t.expose().as_str(), "sv=1&sig=x"),
            AzureCredentials::SharedKey(_) => panic!("SAS expected"),
        }
        assert!(AzureCredentials::resolve(&s, &fs, &|_| None).is_err());
        let bad = |name: &str| (name == "AZURE_STORAGE_KEY").then(|| "not base64!".to_owned());
        let e = AzureCredentials::resolve(&s, &fs, &bad)
            .unwrap_err()
            .to_string();
        assert!(!e.contains("not base64!"), "{e}");
        let dbg = format!("{:?}", AzureCredentials::resolve(&s, &fs, &key).unwrap());
        assert!(!dbg.contains("AAEC"), "{dbg}");
    }
}
