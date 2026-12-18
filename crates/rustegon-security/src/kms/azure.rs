// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `azure-kv`: Azure Key Vault (security.md §6.1, DEC-045 (1)(2)).
//!
//! Wrap: `POST {address}/keys/<name>[/<version>]/wrapkey?api-version=7.4`
//! `{"alg": "RSA-OAEP-256", "value": base64url}` → `{"kid", "value"}`; unwrap: the same at
//! `…/keys/<name>/<version>/unwrapkey`. The ciphertext kept in the wrapped file is
//! `<version>:<value>`, the key version taken from the answer's `kid`, so an unwrap always uses
//! the version that wrapped (Key Vault keeps old versions able to unwrap). Bearer token from the
//! client-credentials flow: `POST {authority}/<tenant_id>/oauth2/v2.0/token` with `client_id`,
//! `client_secret`, scope `https://vault.azure.net/.default`; one token per operation (a node
//! decrypts once at start). `storage.kms.credentials_file` is JSON `{"tenant_id", "client_id",
//! "client_secret", "authority"?}` (`authority` defaults to `https://login.microsoftonline.com`;
//! sovereign clouds and the contract tests change it). Errors quote the service's error code,
//! never a secret or token.

use std::{path::Path, sync::Arc};

use base64::Engine as _;
use bytes::Bytes;
use rustegon_common::{Error, Redacted};
use rustegon_net::http::{HttpClient, HttpResponse, HttpRuntime};
use rustegon_storage::settings::KmsSettings;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{KmsClient, KmsIo, form, kms_client, kms_runtime, post, read_small, unavailable};

/// `storage.encryption_key_provider` value.
pub const PROVIDER: &str = "azure-kv";
/// Key Vault REST API version.
pub const API_VERSION: &str = "7.4";
/// Default Microsoft Entra authority.
const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
/// `OAuth2` scope of Key Vault.
const SCOPE: &str = "https://vault.azure.net/.default";
/// Wrapping algorithm (RSA keys; a 32-byte KEK fits any RSA modulus Key Vault accepts).
const ALG: &str = "RSA-OAEP-256";
/// Largest credentials file.
const MAX_CREDENTIALS_BYTES: u64 = 16 << 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFile {
    tenant_id: String,
    client_id: String,
    // Moved into `Zeroizing` right after parsing.
    client_secret: String,
    #[serde(default)]
    authority: Option<String>,
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A name or version segment: 1–127 of `[A-Za-z0-9-]`.
fn segment(s: &str) -> bool {
    !s.is_empty() && s.len() <= 127 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// An Azure Key Vault client of one key.
pub struct AzureKeyVault {
    // Field order: the clients are dropped before the runtime that drives them.
    vault: Arc<HttpClient>,
    login: Arc<HttpClient>,
    _runtime: HttpRuntime,
    vault_host: String,
    login_host: String,
    /// `keys/<name>`.
    name_path: String,
    /// `<version>` when the configured key names one.
    version: Option<String>,
    tenant_id: String,
    client_id: String,
    client_secret: Redacted<Zeroizing<String>>,
}

impl AzureKeyVault {
    /// A client from `[storage.kms]`: `address` (the vault URL), `key`
    /// (`keys/<name>[/<version>]`), `credentials_file`, optional `ca_file`, `timeout_ms`.
    ///
    /// # Errors
    /// `RGN-4006` for a missing or invalid setting or an unreadable credentials file.
    pub fn new(settings: &KmsSettings, io: &KmsIo) -> Result<Self, Error> {
        let bad = |why: String| unavailable(format!("{PROVIDER}: {why}"));
        let parts: Vec<&str> = settings.key.split('/').collect();
        let (name, version) = match parts.as_slice() {
            ["keys", name] if segment(name) => (*name, None),
            ["keys", name, version] if segment(name) && segment(version) => (*name, Some(*version)),
            _ => {
                return Err(bad(format!(
                    "storage.kms.key {:?} must be keys/<name>[/<version>]",
                    settings.key
                )));
            }
        };
        if settings.address.is_empty() {
            return Err(bad(
                "storage.kms.address (https://<vault>.vault.azure.net) is required".into(),
            ));
        }
        if settings.credentials_file.is_empty() {
            return Err(bad(
                "storage.kms.credentials_file (JSON tenant_id, client_id, client_secret) is \
                 required"
                    .into(),
            ));
        }
        let raw = Zeroizing::new(read_small(
            io.fs.as_ref(),
            Path::new(&settings.credentials_file),
            MAX_CREDENTIALS_BYTES,
        )?);
        // The parser's error could quote the file: report only where it failed.
        let creds: CredentialsFile = serde_json::from_slice(&raw).map_err(|e| {
            bad(format!(
                "{}: not a credentials file (line {}, column {})",
                settings.credentials_file,
                e.line(),
                e.column()
            ))
        })?;
        let secret = Zeroizing::new(creds.client_secret);
        // A tenant is a GUID or a domain name; both go into a URL path segment.
        let tenant_ok = segment(&creds.tenant_id.replace('.', "-"));
        if !tenant_ok || creds.client_id.is_empty() || secret.is_empty() {
            return Err(bad(
                "tenant_id (a GUID or domain), client_id and client_secret must be set".into(),
            ));
        }
        let authority = creds
            .authority
            .unwrap_or_else(|| DEFAULT_AUTHORITY.to_owned());
        let runtime = kms_runtime(PROVIDER)?;
        let (vault, vault_host) = kms_client(PROVIDER, &settings.address, settings, io, &runtime)?;
        let (login, login_host) = kms_client(PROVIDER, &authority, settings, io, &runtime)?;
        Ok(Self {
            vault,
            login,
            _runtime: runtime,
            vault_host,
            login_host,
            name_path: format!("keys/{name}"),
            version: version.map(str::to_owned),
            tenant_id: creds.tenant_id,
            client_id: creds.client_id,
            client_secret: Redacted::new(secret),
        })
    }

    /// A bearer token for Key Vault.
    fn token(&self) -> Result<Redacted<Zeroizing<String>>, Error> {
        let body = Zeroizing::new(format!(
            "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
            form(&self.client_id),
            form(self.client_secret.expose()),
            form(SCOPE)
        ));
        let response = post(
            &self.login,
            format!("/{}/oauth2/v2.0/token", self.tenant_id),
            self.login_host.clone(),
            Bytes::from(body.as_bytes().to_vec()),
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
            // `error` is a code (`invalid_client`); the description is left out.
            let code = json
                .as_ref()
                .and_then(|j| j.get("error"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(unavailable(format!(
                "{PROVIDER} token for client {:?} of tenant {:?}: HTTP {}: {code}",
                self.client_id,
                self.tenant_id,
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

    /// `POST {vault}/{path}/{op}?api-version=…` with `{"alg", "value"}`; the answer's JSON.
    fn key_op(&self, op: &str, path: &str, value: &str) -> Result<Value, Error> {
        let token = Arc::new(self.token()?);
        let body = Bytes::from(json!({ "alg": ALG, "value": value }).to_string());
        let response = post(
            &self.vault,
            format!("/{path}/{op}?api-version={API_VERSION}"),
            self.vault_host.clone(),
            body,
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
                "{PROVIDER} {op} of {path} at {}: unreachable: {e}",
                self.vault_host
            ))
        })?;
        answer(op, path, &response)
    }
}

/// The JSON of a 2xx answer, else `RGN-4006` with the service's error code and message.
fn answer(op: &str, path: &str, response: &HttpResponse) -> Result<Value, Error> {
    let json: Option<Value> = serde_json::from_slice(&response.body).ok();
    if !response.status.is_success() {
        let error = json.as_ref().and_then(|j| j.get("error"));
        let code = error
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut message = error
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        message.truncate(message.floor_char_boundary(200));
        return Err(unavailable(format!(
            "{PROVIDER} {op} of {path}: HTTP {}: {code}: {message}",
            response.status.as_u16()
        )));
    }
    json.ok_or_else(|| unavailable(format!("{PROVIDER} {op} of {path}: the answer is not JSON")))
}

impl KmsClient for AzureKeyVault {
    fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        let path = match &self.version {
            Some(v) => format!("{}/{v}", self.name_path),
            None => self.name_path.clone(),
        };
        let value = Zeroizing::new(b64url(plaintext));
        let answer = self.key_op("wrapkey", &path, &value)?;
        let kid = answer
            .get("kid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = kid.rsplit('/').next().unwrap_or_default();
        let wrapped = answer
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !segment(version) || wrapped.is_empty() {
            return Err(unavailable(format!(
                "{PROVIDER} wrapkey of {path}: answer without kid version or value"
            )));
        }
        Ok(format!("{version}:{wrapped}"))
    }

    fn decrypt(&self, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (version, value) = ciphertext
            .split_once(':')
            .filter(|(v, _)| segment(v))
            .ok_or_else(|| {
                unavailable(format!("{PROVIDER}: ciphertext is not <version>:<value>"))
            })?;
        let path = format!("{}/{version}", self.name_path);
        let answer = self.key_op("unwrapkey", &path, value)?;
        let plain = answer
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| unavailable(format!("{PROVIDER} unwrapkey of {path}: no value")))?;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(plain.trim_end_matches('='))
            .map(Zeroizing::new)
            .map_err(|_| {
                unavailable(format!(
                    "{PROVIDER} unwrapkey of {path}: value is not base64url"
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pd_762_form_encoding_keeps_unreserved_only() {
        assert_eq!(form("a-b.c_d~1"), "a-b.c_d~1");
        assert_eq!(form("p@ss w/rd+="), "p%40ss%20w%2Frd%2B%3D");
        assert_eq!(form(SCOPE), "https%3A%2F%2Fvault.azure.net%2F.default");
    }
}
