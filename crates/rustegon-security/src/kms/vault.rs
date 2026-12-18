// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `vault`: `HashiCorp` Vault / `OpenBao` Transit (security.md §6.1, DEC-045 (4)).
//!
//! `POST {address}/v1/transit/encrypt/{key}` `{"plaintext": base64}` → `data.ciphertext`
//! (`vault:v<n>:…`) and `POST …/decrypt/{key}` `{"ciphertext": …}` → `data.plaintext`, with the
//! token of `storage.kms.credentials_file` in `X-Vault-Token`. Transit keeps every key version
//! able to decrypt unless the operator raises `min_decryption_version`, so a key rotation in
//! Vault needs no action here. Error answers (`{"errors": [...]}`) are quoted, truncated, in the
//! `RGN-4006` message; they never contain the token.

use std::{path::Path, sync::Arc};

use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use http_body_util::Full;
use rustegon_common::{Error, Redacted};
use rustegon_net::http::{HttpClient, HttpResponse, HttpRuntime};
use rustegon_storage::settings::KmsSettings;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{KmsClient, KmsIo, read_small, unavailable};

/// `storage.encryption_key_provider` value.
pub const PROVIDER: &str = "vault";
/// Largest answer read (Transit answers are a few hundred bytes).
const MAX_BODY: usize = 64 << 10;
/// Largest token file.
const MAX_TOKEN_BYTES: u64 = 4096;

/// A Transit client of one key.
pub struct VaultTransit {
    // Field order: the client is dropped before the runtime that drives its connections.
    http: Arc<HttpClient>,
    _runtime: HttpRuntime,
    key: String,
    token: Arc<Redacted<Zeroizing<String>>>,
    host_header: String,
}

impl VaultTransit {
    /// A client from `[storage.kms]`: `address`, `key`, `credentials_file` (the token),
    /// optional `ca_file`, `timeout_ms`.
    ///
    /// # Errors
    /// `RGN-4006` for a missing or invalid setting, an unreadable token or CA file.
    pub fn new(settings: &KmsSettings, io: &KmsIo) -> Result<Self, Error> {
        let bad = |why: String| unavailable(format!("vault: {why}"));
        // A Transit key name is a path segment: keep it to characters that need no encoding.
        if settings.key.is_empty()
            || !settings
                .key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(bad(format!(
                "storage.kms.key {:?} must be a Transit key name ([A-Za-z0-9._-])",
                settings.key
            )));
        }
        if settings.credentials_file.is_empty() {
            return Err(bad(
                "storage.kms.credentials_file (a file holding the token) is required".into(),
            ));
        }
        let raw = Zeroizing::new(read_small(
            io.fs.as_ref(),
            Path::new(&settings.credentials_file),
            MAX_TOKEN_BYTES,
        )?);
        let token = Zeroizing::new(
            std::str::from_utf8(&raw)
                .map_err(|_| bad("the token file is not text".into()))?
                .trim()
                .to_owned(),
        );
        if token.is_empty() || token.contains(['\r', '\n']) {
            return Err(bad("the token file must hold one token".into()));
        }
        let (http, runtime, host_header) =
            super::kms_http(PROVIDER, &settings.address, settings, io)?;
        Ok(Self {
            http,
            _runtime: runtime,
            key: settings.key.clone(),
            token: Arc::new(Redacted::new(token)),
            host_header,
        })
    }

    /// `POST /v1/transit/{op}/{key}` with `body`; the `data` object of a 2xx answer.
    fn call(&self, op: &'static str, body: &Value) -> Result<Value, Error> {
        let path = format!("/v1/transit/{op}/{}", self.key);
        let body = Bytes::from(body.to_string());
        let http = Arc::clone(&self.http);
        let token = Arc::clone(&self.token);
        let host = self.host_header.clone();
        let response = self
            .http
            .run(async move {
                let build = || {
                    http::Request::builder()
                        .method(Method::POST)
                        .uri(path.as_str())
                        .header("host", host.as_str())
                        .header("x-vault-token", token.expose().as_str())
                        .header("content-type", "application/json")
                        .header("content-length", body.len().to_string())
                        .body(Full::new(body.clone()))
                        .map_err(|e| std::io::Error::other(e.to_string()))
                };
                http.execute(&build, MAX_BODY, &rustegon_net::http::transient_status)
                    .await
            })
            .map_err(|e| unavailable(format!("vault transit {op}: {e}")))?
            .map_err(|e| {
                unavailable(format!(
                    "vault transit {op} of key {:?} at {}: unreachable: {e}",
                    self.key, self.host_header
                ))
            })?;
        self.answer(op, &response)
    }

    fn answer(&self, op: &str, response: &HttpResponse) -> Result<Value, Error> {
        let json: Option<Value> = serde_json::from_slice(&response.body).ok();
        if !response.status.is_success() {
            let mut why = json
                .as_ref()
                .and_then(|j| j.get("errors"))
                .and_then(Value::as_array)
                .map(|e| {
                    e.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default();
            why.truncate(why.floor_char_boundary(200));
            return Err(unavailable(format!(
                "vault transit {op} of key {:?}: HTTP {}{}{why}",
                self.key,
                response.status.as_u16(),
                if why.is_empty() { "" } else { ": " }
            )));
        }
        json.and_then(|mut j| j.get_mut("data").map(Value::take))
            .ok_or_else(|| {
                unavailable(format!(
                    "vault transit {op} of key {:?}: answer without data",
                    self.key
                ))
            })
    }
}

impl KmsClient for VaultTransit {
    fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(plaintext));
        let data = self.call("encrypt", &json!({ "plaintext": b64.as_str() }))?;
        data.get("ciphertext")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| unavailable("vault transit encrypt: no ciphertext in the answer"))
    }

    fn decrypt(&self, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let data = self.call("decrypt", &json!({ "ciphertext": ciphertext }))?;
        let b64 = Zeroizing::new(
            data.get("plaintext")
                .and_then(Value::as_str)
                .ok_or_else(|| unavailable("vault transit decrypt: no plaintext in the answer"))?
                .to_owned(),
        );
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| unavailable("vault transit decrypt: the plaintext is not base64"))
    }
}
