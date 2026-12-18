// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! KMS providers (security.md §6.1, PD-762, FR-EAR-002): a KMS is one more *source* of the
//! node's local 32-byte KEK, like the `file` and `env` providers.
//!
//! At start the node reads `storage.encryption_key_wrapped_file` ([`WrappedKek`]), asks the KMS
//! once to decrypt it, checks the key check value, and from then on wraps and unwraps DEKs
//! locally through [`FileKekProvider`]: no flush, compaction or backup ever waits on the KMS,
//! and the KEK id stays `file:<kcv>` (DEC-016), so moving a store between `file`, `env` and a
//! KMS rewraps nothing. Every failure is `RGN-4006 KeyUnavailable` naming the provider, the key
//! and the HTTP status; never a token, a credential or key material.
//!
//! Providers: `vault` (Transit, [`vault`]), `aws-kms` ([`aws`]), `azure-kv` ([`azure`]), `gcp-kms`
//! ([`gcp`]), `dpapi` (Windows, [`dpapi`]); any other name is `RGN-5007` `reason = not_implemented`.

pub mod aws;
pub mod azure;
pub mod dpapi;
pub mod gcp;
pub mod vault;

use std::{path::Path, sync::Arc};

use bytes::Bytes;

use rustegon_common::{Error, ErrorCode};
use rustegon_net::{
    TlsMinVersion,
    http::{HttpClient, HttpIo, HttpOptions, HttpResponse, HttpRuntime, Origin, client_tls_config},
};
use rustegon_sim_api::{FileSystem, OpenMode};
use rustegon_storage::{
    encryption::{FileKekProvider, KEY_LEN, KekProvider, SecretKey},
    settings::{KmsSettings, StorageSettings},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Format version of [`WrappedKek`] written by this build.
pub const WRAPPED_FORMAT_VERSION: u32 = 1;
/// Largest wrapped file read (a Vault ciphertext of 32 bytes is under 100 characters).
const MAX_WRAPPED_BYTES: u64 = 64 << 10;
/// Prefix of a local KEK id (`rustegon_storage::encryption::FileKekProvider`).
const LOCAL_ID_PREFIX: &str = "file:";

/// `encryption_key_wrapped_file` v1 (security.md §6.1): JSON, owner-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedKek {
    /// [`WRAPPED_FORMAT_VERSION`].
    pub format_version: u32,
    /// The provider that wrapped it (`vault`, ...).
    pub provider: String,
    /// The KMS key, as configured (`storage.kms.key`).
    pub key: String,
    /// Key check value of the KEK: the hex part of its id `file:<kcv>`.
    pub kcv: String,
    /// The provider's ciphertext (Vault: `vault:v1:…`).
    pub ciphertext: String,
}

/// A KMS that encrypts and decrypts the 32-byte KEK.
pub trait KmsClient: Send + Sync {
    /// The provider's ciphertext of `plaintext`.
    ///
    /// # Errors
    /// `RGN-4006` when the KMS refuses or cannot be reached.
    fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error>;

    /// The plaintext of `ciphertext`.
    ///
    /// # Errors
    /// `RGN-4006` when the KMS refuses or cannot be reached.
    fn decrypt(&self, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, Error>;
}

/// Injected I/O (ADR-029): files (wrapped KEK, credentials, CA) and the HTTP client's network,
/// clock and randomness.
#[derive(Clone)]
pub struct KmsIo {
    /// Reads the wrapped file, the credentials file and the CA file.
    pub fs: Arc<dyn FileSystem>,
    /// Network, clock and jitter of the HTTPS client.
    pub http: HttpIo,
}

/// `RGN-4006` with `message` (never secret material).
pub(crate) fn unavailable(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::KeyUnavailable, message.into())
}

/// Reads a small file whole (at most `max` bytes).
pub(crate) fn read_small(fs: &dyn FileSystem, path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    let what = |e: std::io::Error| unavailable(format!("{}: {e}", path.display()));
    let file = fs.open(path, OpenMode::Read).map_err(what)?;
    let size = file.size().map_err(what)?;
    if size > max {
        return Err(unavailable(format!(
            "{}: {size} bytes, more than the {max} a key file may hold",
            path.display()
        )));
    }
    let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
    file.read_exact_at(&mut buf, 0).map_err(what)?;
    Ok(buf)
}

/// Attempts per KMS request (connection errors, 429, 5xx).
const ATTEMPTS: u32 = 3;

/// Form-urlencoding of a value (RFC 3986 unreserved characters kept).
pub(crate) fn form(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The private runtime that drives a provider's HTTPS clients (keep it alive as long as they
/// are).
pub(crate) fn kms_runtime(provider: &str) -> Result<HttpRuntime, Error> {
    HttpRuntime::new("rustegon-kms")
        .map_err(|e| unavailable(format!("{provider}: client runtime: {e}")))
}

/// An HTTPS client of `address` for a KMS provider, driven by `runtime`: TLS with `ca_file` or
/// the OS roots (plain HTTP only with a warning, for local emulators), `timeout_ms` per
/// attempt, three attempts. Returns the client and the `Host` header.
pub(crate) fn kms_client(
    provider: &str,
    address: &str,
    settings: &KmsSettings,
    io: &KmsIo,
    runtime: &HttpRuntime,
) -> Result<(Arc<HttpClient>, String), Error> {
    let bad = |why: String| unavailable(format!("{provider}: {why}"));
    let origin = Origin::parse(address).map_err(|e| bad(format!("address {address:?}: {e}")))?;
    let tls = if origin.https {
        let ca = (!settings.ca_file.is_empty()).then(|| Path::new(&settings.ca_file));
        Some(
            client_tls_config(ca, io.fs.as_ref(), &io.http.clock, TlsMinVersion::Tls12)
                .map_err(|e| bad(format!("TLS: {e}")))?,
        )
    } else {
        tracing::warn!(
            provider,
            address,
            "the key provider uses plain HTTP: credentials and the key travel unencrypted"
        );
        None
    };
    let timeout = std::time::Duration::from_millis(settings.timeout_ms);
    let host_header = origin.host_header();
    let http = HttpClient::new(
        runtime,
        origin,
        tls,
        io.http.clone(),
        HttpOptions {
            max_attempts: ATTEMPTS,
            connect_timeout: timeout,
            request_timeout: timeout,
        },
        format!("{provider} {address}"),
    )
    .map_err(bad)?;
    Ok((Arc::new(http), host_header))
}

/// [`kms_client`] on a runtime of its own.
pub(crate) fn kms_http(
    provider: &str,
    address: &str,
    settings: &KmsSettings,
    io: &KmsIo,
) -> Result<(Arc<HttpClient>, HttpRuntime, String), Error> {
    let runtime = kms_runtime(provider)?;
    let (http, host) = kms_client(provider, address, settings, io, &runtime)?;
    Ok((http, runtime, host))
}

/// `POST` of `body` to `path` through `http` (built per attempt by `headers`, which returns
/// the extra headers), retried on transport errors, 429 and 5xx; the response.
pub(crate) fn post(
    http: &Arc<HttpClient>,
    path: String,
    host: String,
    body: Bytes,
    headers: Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>,
) -> Result<std::io::Result<HttpResponse>, Error> {
    let client = Arc::clone(http);
    http.run(async move {
        let build = || {
            let mut builder = http::Request::builder()
                .method(http::Method::POST)
                .uri(path.as_str())
                .header("host", host.as_str())
                .header("content-length", body.len().to_string());
            for (name, value) in headers() {
                builder = builder.header(name, value);
            }
            builder
                .body(http_body_util::Full::new(body.clone()))
                .map_err(|e| std::io::Error::other(e.to_string()))
        };
        client
            .execute(
                &build,
                MAX_ANSWER_BYTES,
                &rustegon_net::http::transient_status,
            )
            .await
    })
    .map_err(|e| unavailable(format!("KMS client: {e}")))
}

/// Largest KMS answer read.
const MAX_ANSWER_BYTES: usize = 64 << 10;

/// The client of the configured provider.
///
/// # Errors
/// `RGN-4006` for unusable settings or credentials; `RGN-5007` `reason = not_implemented` for a
/// provider of a later step of lane K.
pub fn client(settings: &StorageSettings, io: &KmsIo) -> Result<Box<dyn KmsClient>, Error> {
    match settings.encryption_key_provider.as_str() {
        vault::PROVIDER => Ok(Box::new(vault::VaultTransit::new(&settings.kms, io)?)),
        aws::PROVIDER => Ok(Box::new(aws::AwsKms::new(&settings.kms, io)?)),
        azure::PROVIDER => Ok(Box::new(azure::AzureKeyVault::new(&settings.kms, io)?)),
        gcp::PROVIDER => Ok(Box::new(gcp::GcpKms::new(&settings.kms, io)?)),
        dpapi::PROVIDER => Ok(Box::new(dpapi::Dpapi::new()?)),
        other => Err(Error::new(
            ErrorCode::VersionIncompatible,
            format!("the {other} key provider is not available in this build yet (PD-762)"),
        )
        .with_detail("reason", "not_implemented")
        .with_detail("operation", format!("key provider {other}"))),
    }
}

/// The hex key check value of a local KEK.
fn kcv_of(kek: &FileKekProvider) -> String {
    let id = kek.key_id().as_str();
    id.strip_prefix(LOCAL_ID_PREFIX).unwrap_or(id).to_owned()
}

/// Wraps `key` with `kms` into a [`WrappedKek`] for `settings` (`rustegon key kms-wrap`).
///
/// # Errors
/// As [`KmsClient::encrypt`].
pub fn wrap_kek(
    settings: &StorageSettings,
    kms: &dyn KmsClient,
    key: &SecretKey,
) -> Result<WrappedKek, Error> {
    let ciphertext = kms.encrypt(key.expose_secret())?;
    Ok(WrappedKek {
        format_version: WRAPPED_FORMAT_VERSION,
        provider: settings.encryption_key_provider.clone(),
        key: settings.kms.key.clone(),
        kcv: kcv_of(&FileKekProvider::from_key(key.clone())),
        ciphertext,
    })
}

/// Parses a wrapped file and checks that it belongs to the configured provider and key.
///
/// # Errors
/// `RGN-5007` for a newer format; `RGN-4006` for anything else that does not match.
pub fn parse_wrapped(settings: &StorageSettings, bytes: &[u8]) -> Result<WrappedKek, Error> {
    #[derive(Deserialize)]
    struct Probe {
        format_version: u64,
    }
    let file = &settings.encryption_key_wrapped_file;
    let probe: Probe = serde_json::from_slice(bytes)
        .map_err(|e| unavailable(format!("{file}: not a wrapped key file: {e}")))?;
    if probe.format_version > u64::from(WRAPPED_FORMAT_VERSION) {
        return Err(Error::new(
            ErrorCode::VersionIncompatible,
            format!(
                "{file}: wrapped key format {} is newer than {WRAPPED_FORMAT_VERSION}",
                probe.format_version
            ),
        ));
    }
    let wrapped: WrappedKek = serde_json::from_slice(bytes)
        .map_err(|e| unavailable(format!("{file}: not a wrapped key file: {e}")))?;
    if wrapped.provider != settings.encryption_key_provider {
        return Err(unavailable(format!(
            "{file} was wrapped by the {} provider, not {}",
            wrapped.provider, settings.encryption_key_provider
        )));
    }
    if wrapped.key != settings.kms.key {
        return Err(unavailable(format!(
            "{file} was wrapped with KMS key {:?}, not the configured {:?}",
            wrapped.key, settings.kms.key
        )));
    }
    Ok(wrapped)
}

/// Decrypts `wrapped` with `kms` and checks its key check value: the local KEK provider.
///
/// # Errors
/// `RGN-4006` when the KMS fails or returns another key.
pub fn unwrap_kek(wrapped: &WrappedKek, kms: &dyn KmsClient) -> Result<FileKekProvider, Error> {
    let plain = kms.decrypt(&wrapped.ciphertext)?;
    let bytes: [u8; KEY_LEN] = plain.as_slice().try_into().map_err(|_| {
        unavailable(format!(
            "the {} KMS returned {} bytes for key {:?}, not a {KEY_LEN}-byte KEK",
            wrapped.provider,
            plain.len(),
            wrapped.key
        ))
    })?;
    let kek = FileKekProvider::from_key(SecretKey::from_bytes(bytes));
    if kcv_of(&kek) != wrapped.kcv {
        return Err(unavailable(format!(
            "the key the {} KMS returned for {:?} does not match the key check value {} of \
             the wrapped file",
            wrapped.provider, wrapped.key, wrapped.kcv
        )));
    }
    Ok(kek)
}

/// The KEK provider of a KMS-configured node (`storage.kek_from_kms()`): one KMS call.
///
/// # Errors
/// `RGN-4006` (the node refuses to start), `RGN-5007` for a newer wrapped file.
pub fn load_kek(settings: &StorageSettings, io: &KmsIo) -> Result<Arc<FileKekProvider>, Error> {
    let bytes = read_small(
        io.fs.as_ref(),
        Path::new(&settings.encryption_key_wrapped_file),
        MAX_WRAPPED_BYTES,
    )?;
    let wrapped = parse_wrapped(settings, &bytes)?;
    let kms = client(settings, io)?;
    Ok(Arc::new(unwrap_kek(&wrapped, kms.as_ref())?))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rustegon_storage::settings::KmsSettings;

    use super::*;

    /// A KMS that XORs with a byte: enough to check the wrap/unwrap plumbing.
    struct XorKms(u8, Mutex<u32>);

    impl KmsClient for XorKms {
        fn encrypt(&self, plaintext: &[u8]) -> Result<String, Error> {
            *self.1.lock().unwrap() += 1;
            Ok(plaintext.iter().fold(String::new(), |mut out, b| {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{:02x}", b ^ self.0));
                out
            }))
        }

        fn decrypt(&self, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
            *self.1.lock().unwrap() += 1;
            let bytes = (0..ciphertext.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&ciphertext[i..i + 2], 16).unwrap() ^ self.0)
                .collect();
            Ok(Zeroizing::new(bytes))
        }
    }

    fn settings() -> StorageSettings {
        StorageSettings {
            encryption: "aes-256-gcm".into(),
            encryption_key_provider: "vault".into(),
            encryption_key_wrapped_file: "/w.json".into(),
            kms: KmsSettings {
                key: "rustegon".into(),
                ..KmsSettings::default()
            },
            ..StorageSettings::default()
        }
    }

    #[test]
    fn pd_762_wrapped_kek_round_trip_keeps_the_local_id() {
        let kms = XorKms(0x5a, Mutex::new(0));
        let key = SecretKey::from_bytes([7; KEY_LEN]);
        let local = FileKekProvider::from_key(key.clone());
        let wrapped = wrap_kek(&settings(), &kms, &key).unwrap();
        assert_eq!(format!("file:{}", wrapped.kcv), local.key_id().as_str());
        let json = serde_json::to_vec(&wrapped).unwrap();
        let parsed = parse_wrapped(&settings(), &json).unwrap();
        let kek = unwrap_kek(&parsed, &kms).unwrap();
        assert_eq!(
            kek.key_id(),
            local.key_id(),
            "same KEK id as the file provider"
        );
        assert_eq!(*kms.1.lock().unwrap(), 2, "one call each way");
    }

    #[test]
    fn pd_762_wrong_key_provider_or_format_refuses() {
        let kms = XorKms(0x5a, Mutex::new(0));
        let mut wrapped = wrap_kek(&settings(), &kms, &SecretKey::from_bytes([7; 32])).unwrap();
        // Another plaintext (a KMS answering for another key) fails the check value.
        let other = XorKms(0x33, Mutex::new(0));
        let err = unwrap_kek(&wrapped, &other).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KeyUnavailable);
        assert!(err.message().contains("key check value"), "{err}");
        let json = |w: &WrappedKek| serde_json::to_vec(w).unwrap();
        let mut s = settings();
        s.kms.key = "other".into();
        let err = parse_wrapped(&s, &json(&wrapped)).unwrap_err();
        assert!(err.message().contains("KMS key"), "{err}");
        let mut s = settings();
        s.encryption_key_provider = "aws-kms".into();
        let err = parse_wrapped(&s, &json(&wrapped)).unwrap_err();
        assert!(err.message().contains("provider"), "{err}");
        let mut newer = wrapped.clone();
        newer.format_version = 2;
        assert_eq!(
            parse_wrapped(&settings(), &json(&newer))
                .unwrap_err()
                .code(),
            ErrorCode::VersionIncompatible
        );
        assert_eq!(
            parse_wrapped(&settings(), b"{").unwrap_err().code(),
            ErrorCode::KeyUnavailable
        );
        // A short plaintext.
        wrapped.ciphertext = "00".into();
        assert_eq!(
            unwrap_kek(&wrapped, &kms).unwrap_err().code(),
            ErrorCode::KeyUnavailable
        );
    }
}
