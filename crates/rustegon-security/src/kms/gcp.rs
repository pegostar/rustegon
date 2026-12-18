// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `gcp-kms`: Google Cloud KMS (security.md §6.1, DEC-045 (1)(2)).
//!
//! `POST {endpoint}/v1/{key}:encrypt` `{"plaintext": base64}` → `{"ciphertext"}` and
//! `…:decrypt` `{"ciphertext"}` → `{"plaintext"}`; `{key}` is
//! `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>` and the ciphertext names the key
//! version that encrypted it, so a rotation in Cloud KMS needs no action here. The bearer token
//! comes from the service account of `storage.kms.credentials_file` (its JSON key file): a JWT
//! `{iss: client_email, scope: …/auth/cloudkms, aud: token_uri, iat, exp: iat + 1 h}` signed
//! RS256 with the account's private key (`rustls`' `ring` provider, no new dependency), traded
//! at `token_uri` (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`); one token per
//! operation (a node decrypts once at start). The endpoint is `https://cloudkms.googleapis.com`
//! unless `storage.kms.address` overrides it. Errors quote the service's status, never the key
//! or a token.

use std::{path::Path, sync::Arc};

use base64::Engine as _;
use bytes::Bytes;
use rustegon_common::{Error, Redacted};
use rustegon_net::http::{
    HttpClient, HttpResponse, HttpRuntime,
    google::{JWT_BEARER_GRANT, ServiceAccountKey, split_url},
};
use rustegon_storage::settings::KmsSettings;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{KmsClient, KmsIo, form, kms_client, kms_runtime, post, read_small, unavailable};

/// `storage.encryption_key_provider` value.
pub const PROVIDER: &str = "gcp-kms";
/// Default Cloud KMS endpoint.
const DEFAULT_ENDPOINT: &str = "https://cloudkms.googleapis.com";
/// `OAuth2` scope of Cloud KMS.
const SCOPE: &str = "https://www.googleapis.com/auth/cloudkms";
/// Largest service-account key file.
const MAX_CREDENTIALS_BYTES: u64 = 64 << 10;

/// A Cloud KMS client of one key.
pub struct GcpKms {
    // Field order: the clients are dropped before the runtime that drives them.
    kms: Arc<HttpClient>,
    login: Arc<HttpClient>,
    _runtime: HttpRuntime,
    kms_host: String,
    login_host: String,
    /// Path of `token_uri`.
    token_path: String,
    account: ServiceAccountKey,
    key: String,
}

impl GcpKms {
    /// A client from `[storage.kms]`: `key`, `credentials_file` (the service-account JSON key),
    /// optional `address`, `ca_file`, `timeout_ms`.
    ///
    /// # Errors
    /// `RGN-4006` for a missing or invalid setting or an unusable key file.
    pub fn new(settings: &KmsSettings, io: &KmsIo) -> Result<Self, Error> {
        let bad = |why: String| unavailable(format!("{PROVIDER}: {why}"));
        let segment = |s: &str| {
            !s.is_empty()
                && s.len() <= 63
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        };
        let parts: Vec<&str> = settings.key.split('/').collect();
        let valid = matches!(
            parts.as_slice(),
            ["projects", p, "locations", l, "keyRings", r, "cryptoKeys", k]
                if [p, l, r, k].iter().all(|s| segment(s))
        );
        if !valid {
            return Err(bad(format!(
                "storage.kms.key {:?} must be \
                 projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>",
                settings.key
            )));
        }
        if settings.credentials_file.is_empty() {
            return Err(bad(
                "storage.kms.credentials_file (the service-account JSON key) is required".into(),
            ));
        }
        let path = Path::new(&settings.credentials_file);
        let raw = Zeroizing::new(read_small(io.fs.as_ref(), path, MAX_CREDENTIALS_BYTES)?);
        let account = ServiceAccountKey::from_json(&raw, path).map_err(bad)?;
        let (token_base, token_path) = split_url(&account.token_uri)
            .map_err(|e| bad(format!("token_uri {:?}: {e}", account.token_uri)))?;
        let endpoint = if settings.address.is_empty() {
            DEFAULT_ENDPOINT.to_owned()
        } else {
            settings.address.clone()
        };
        let runtime = kms_runtime(PROVIDER)?;
        let (kms, kms_host) = kms_client(PROVIDER, &endpoint, settings, io, &runtime)?;
        let (login, login_host) = kms_client(PROVIDER, &token_base, settings, io, &runtime)?;
        Ok(Self {
            kms,
            login,
            _runtime: runtime,
            kms_host,
            login_host,
            token_path,
            account,
            key: settings.key.clone(),
        })
    }

    /// A bearer token for Cloud KMS.
    fn token(&self) -> Result<Redacted<Zeroizing<String>>, Error> {
        let now = self
            .login
            .io()
            .clock
            .wall()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let body = format!(
            "grant_type={}&assertion={}",
            form(JWT_BEARER_GRANT),
            form(
                &self
                    .account
                    .assertion(SCOPE, now)
                    .map_err(|e| unavailable(format!("{PROVIDER}: {e}")))?
            )
        );
        let response = post(
            &self.login,
            self.token_path.clone(),
            self.login_host.clone(),
            Bytes::from(body),
            Arc::new(|| {
                vec![(
                    "content-type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                )]
            }),
        )?
        .map_err(|e| {
            unavailable(format!(
                "{PROVIDER} token at {}: unreachable: {e}",
                self.login_host
            ))
        })?;
        let json: Option<Value> = serde_json::from_slice(&response.body).ok();
        if !response.status.is_success() {
            let code = json
                .as_ref()
                .and_then(|j| j.get("error"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(unavailable(format!(
                "{PROVIDER} token for {}: HTTP {}: {code}",
                self.account.client_email,
                response.status.as_u16()
            )));
        }
        json.and_then(|j| {
            j.get("access_token")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .map(|t| Redacted::new(Zeroizing::new(t)))
        .ok_or_else(|| unavailable(format!("{PROVIDER} token: no access_token in the answer")))
    }

    /// `POST /v1/{key}:{op}` with `body`; the answer's JSON.
    fn call(&self, op: &str, body: &Value) -> Result<Value, Error> {
        let token = Arc::new(self.token()?);
        let response = post(
            &self.kms,
            format!("/v1/{}:{op}", self.key),
            self.kms_host.clone(),
            Bytes::from(body.to_string()),
            Arc::new(move || {
                vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    (
                        "authorization".to_owned(),
                        format!("Bearer {}", token.expose().as_str()),
                    ),
                ]
            }),
        )?
        .map_err(|e| {
            unavailable(format!(
                "{PROVIDER} {op} of {} at {}: unreachable: {e}",
                self.key, self.kms_host
            ))
        })?;
        self.answer(op, &response)
    }

    fn answer(&self, op: &str, response: &HttpResponse) -> Result<Value, Error> {
        let json: Option<Value> = serde_json::from_slice(&response.body).ok();
        if !response.status.is_success() {
            let error = json.as_ref().and_then(|j| j.get("error"));
            let status = error
                .and_then(|e| e.get("status"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let mut message = error
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            message.truncate(message.floor_char_boundary(200));
            return Err(unavailable(format!(
                "{PROVIDER} {op} of {}: HTTP {}: {status}: {message}",
                self.key,
                response.status.as_u16()
            )));
        }
        json.ok_or_else(|| {
            unavailable(format!(
                "{PROVIDER} {op} of {}: the answer is not JSON",
                self.key
            ))
        })
    }
}

impl KmsClient for GcpKms {
    fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(plaintext));
        let answer = self.call("encrypt", &json!({ "plaintext": b64.as_str() }))?;
        answer
            .get("ciphertext")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| unavailable(format!("{PROVIDER} encrypt: no ciphertext")))
    }

    fn decrypt(&self, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let answer = self.call("decrypt", &json!({ "ciphertext": ciphertext }))?;
        let b64 = Zeroizing::new(
            answer
                .get("plaintext")
                .and_then(Value::as_str)
                .ok_or_else(|| unavailable(format!("{PROVIDER} decrypt: no plaintext")))?
                .to_owned(),
        );
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| unavailable(format!("{PROVIDER} decrypt: the plaintext is not base64")))
    }
}
