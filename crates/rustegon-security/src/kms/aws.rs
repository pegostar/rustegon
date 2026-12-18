// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `aws-kms`: AWS Key Management Service (security.md §6.1, DEC-045 (1)(2)).
//!
//! `POST /` with `X-Amz-Target: TrentService.Encrypt|Decrypt`, JSON 1.1 bodies
//! (`{"KeyId", "Plaintext"}` → `CiphertextBlob`, `{"KeyId", "CiphertextBlob"}` → `Plaintext`, all
//! base64), signed with `SigV4` for service `kms` (`rustegon_net::http::sigv4`, shared with the
//! S3 destination). The endpoint is `https://kms.<region>.amazonaws.com` unless
//! `storage.kms.address` overrides it (VPC endpoints, emulators). Credentials come from
//! `storage.kms.credentials_file`, JSON `{"access_key_id", "secret_access_key",
//! "session_token"?}` (the shape of `[backup.s3]`); there is no instance-role lookup. Error
//! answers (`{"__type", "message"}`) are quoted, truncated, in the `RGN-4006` message.

use std::{path::Path, sync::Arc};

use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use http_body_util::Full;
use rustegon_common::{Error, Redacted};
use rustegon_net::http::{HttpClient, HttpResponse, HttpRuntime, sigv4};
use rustegon_storage::settings::KmsSettings;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{KmsClient, KmsIo, kms_http, read_small, unavailable};

/// `storage.encryption_key_provider` value.
pub const PROVIDER: &str = "aws-kms";
/// Largest answer read.
const MAX_BODY: usize = 64 << 10;
/// Largest credentials file.
const MAX_CREDENTIALS_BYTES: u64 = 16 << 10;

/// The credentials file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFile {
    access_key_id: String,
    // Moved into `Zeroizing` right after parsing (the move keeps the same buffer).
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
}

/// Signing material, shared with the request futures.
struct Signer {
    access_key_id: String,
    secret_access_key: Redacted<Zeroizing<String>>,
    session_token: Option<Redacted<Zeroizing<String>>>,
    region: String,
}

/// An AWS KMS client of one key.
pub struct AwsKms {
    // Field order: the client is dropped before the runtime that drives its connections.
    http: Arc<HttpClient>,
    _runtime: HttpRuntime,
    key: String,
    signer: Arc<Signer>,
    host_header: String,
}

impl AwsKms {
    /// A client from `[storage.kms]`: `region` (required), `key`, `credentials_file`,
    /// optional `address`, `ca_file`, `timeout_ms`.
    ///
    /// # Errors
    /// `RGN-4006` for a missing or invalid setting or an unreadable credentials file.
    pub fn new(settings: &KmsSettings, io: &KmsIo) -> Result<Self, Error> {
        let bad = |why: String| unavailable(format!("{PROVIDER}: {why}"));
        if settings.region.is_empty()
            || !settings
                .region
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(bad(format!(
                "storage.kms.region {:?} must be an AWS region such as eu-south-1",
                settings.region
            )));
        }
        if settings.credentials_file.is_empty() {
            return Err(bad(
                "storage.kms.credentials_file (JSON access_key_id, secret_access_key) is required"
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
        if creds.access_key_id.is_empty() || creds.secret_access_key.is_empty() {
            return Err(bad("empty access_key_id or secret_access_key".into()));
        }
        let address = if settings.address.is_empty() {
            format!("https://kms.{}.amazonaws.com", settings.region)
        } else {
            settings.address.clone()
        };
        let (http, runtime, host_header) = kms_http(PROVIDER, &address, settings, io)?;
        Ok(Self {
            http,
            _runtime: runtime,
            key: settings.key.clone(),
            signer: Arc::new(Signer {
                access_key_id: creds.access_key_id,
                secret_access_key: Redacted::new(Zeroizing::new(creds.secret_access_key)),
                session_token: creds
                    .session_token
                    .map(|t| Redacted::new(Zeroizing::new(t))),
                region: settings.region.clone(),
            }),
            host_header,
        })
    }

    /// `TrentService.<target>` with `body`; the JSON answer of a 2xx.
    fn call(&self, target: &'static str, body: &Value) -> Result<Value, Error> {
        let body = Bytes::from(body.to_string());
        let http = Arc::clone(&self.http);
        let signer = Arc::clone(&self.signer);
        let host = self.host_header.clone();
        let response = self
            .http
            .run(async move {
                let clock = Arc::clone(&http.io().clock);
                let build = || {
                    // Signed per attempt: the time is part of the signature.
                    let amz_date = sigv4::amz_date(clock.wall());
                    let payload = sigv4::sha256_hex(&body);
                    let mut headers = vec![
                        (
                            "content-type".to_owned(),
                            "application/x-amz-json-1.1".to_owned(),
                        ),
                        ("host".to_owned(), host.clone()),
                        ("x-amz-date".to_owned(), amz_date.clone()),
                        ("x-amz-target".to_owned(), format!("TrentService.{target}")),
                    ];
                    if let Some(token) = &signer.session_token {
                        headers.push((
                            "x-amz-security-token".to_owned(),
                            token.expose().as_str().to_owned(),
                        ));
                    }
                    let authorization = sigv4::authorization(
                        &sigv4::SigningCredentials {
                            access_key_id: &signer.access_key_id,
                            secret_access_key: signer.secret_access_key.expose().as_str(),
                        },
                        &sigv4::SigningScope {
                            amz_date: &amz_date,
                            region: &signer.region,
                            service: "kms",
                        },
                        &sigv4::SigningRequest {
                            method: "POST",
                            canonical_uri: "/",
                            query: &[],
                            headers: &headers,
                            payload_sha256: &payload,
                        },
                    );
                    let mut builder = http::Request::builder()
                        .method(Method::POST)
                        .uri("/")
                        .header("authorization", authorization)
                        .header("content-length", body.len().to_string());
                    for (name, value) in &headers {
                        builder = builder.header(name.as_str(), value.as_str());
                    }
                    builder
                        .body(Full::new(body.clone()))
                        .map_err(|e| std::io::Error::other(e.to_string()))
                };
                http.execute(&build, MAX_BODY, &rustegon_net::http::transient_status)
                    .await
            })
            .map_err(|e| unavailable(format!("{PROVIDER} {target}: {e}")))?
            .map_err(|e| {
                unavailable(format!(
                    "{PROVIDER} {target} of key {:?} at {}: unreachable: {e}",
                    self.key, self.host_header
                ))
            })?;
        self.answer(target, &response)
    }

    fn answer(&self, target: &str, response: &HttpResponse) -> Result<Value, Error> {
        let json: Option<Value> = serde_json::from_slice(&response.body).ok();
        if !response.status.is_success() {
            let field = |name: &str| {
                json.as_ref()
                    .and_then(|j| j.get(name))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            // `__type` may be `com.amazonaws.kms#NotFoundException`: keep the name.
            let kind = field("__type");
            let kind = kind.rsplit('#').next().unwrap_or_default().to_owned();
            let mut message = field("message");
            if message.is_empty() {
                message = field("Message");
            }
            message.truncate(message.floor_char_boundary(200));
            return Err(unavailable(format!(
                "{PROVIDER} {target} of key {:?}: HTTP {}: {kind}: {message}",
                self.key,
                response.status.as_u16()
            )));
        }
        json.ok_or_else(|| {
            unavailable(format!(
                "{PROVIDER} {target} of key {:?}: the answer is not JSON",
                self.key
            ))
        })
    }
}

impl KmsClient for AwsKms {
    fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(plaintext));
        let answer = self.call(
            "Encrypt",
            &json!({ "KeyId": self.key, "Plaintext": b64.as_str() }),
        )?;
        answer
            .get("CiphertextBlob")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| unavailable(format!("{PROVIDER} Encrypt: no CiphertextBlob")))
    }

    fn decrypt(&self, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let answer = self.call(
            "Decrypt",
            &json!({ "KeyId": self.key, "CiphertextBlob": ciphertext }),
        )?;
        let b64 = Zeroizing::new(
            answer
                .get("Plaintext")
                .and_then(Value::as_str)
                .ok_or_else(|| unavailable(format!("{PROVIDER} Decrypt: no Plaintext")))?
                .to_owned(),
        );
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| unavailable(format!("{PROVIDER} Decrypt: the plaintext is not base64")))
    }
}
