// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Google service-account authentication shared by the `gcp-kms` provider and the GCS backup
//! destination (PD-762, PD-764): the JSON key file and the signed assertion
//! (`{iss: client_email, scope, aud: token_uri, iat, exp: iat + 1 h}`, RS256 with the account's
//! private key through `rustls`' `ring` provider, no new dependency) that the caller trades at
//! `token_uri` with [`JWT_BEARER_GRANT`]. Errors never quote the key file.

use std::{path::Path, sync::Arc};

use base64::Engine as _;
use rustls::{SignatureScheme, crypto::ring::sign::any_supported_type, sign::SigningKey};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::Origin;
use crate::parse_private_key;

/// `grant_type` of the token request.
pub const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// Lifetime asked for an assertion (and so for the token it buys).
pub const ASSERTION_SECS: u64 = 3600;

/// The fields of a service-account key file used here (the file has more).
#[derive(Deserialize)]
struct KeyFile {
    client_email: String,
    // Moved into `Zeroizing` right after parsing.
    private_key: String,
    token_uri: String,
    #[serde(default)]
    project_id: Option<String>,
}

/// A parsed service-account key.
pub struct ServiceAccountKey {
    /// The account's email (the assertion's issuer).
    pub client_email: String,
    /// Where the assertion is traded for a token.
    pub token_uri: String,
    /// The account's project, when the file names it.
    pub project_id: Option<String>,
    signing_key: Arc<dyn SigningKey>,
}

impl std::fmt::Debug for ServiceAccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccountKey")
            .field("client_email", &self.client_email)
            .finish_non_exhaustive()
    }
}

/// Base64url without padding (JWT encoding).
#[must_use]
pub fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The RS256 signature of `message` with `key`.
///
/// # Errors
/// A message when the key is not RSA or signing fails.
pub fn rs256(key: &dyn SigningKey, message: &[u8]) -> Result<Vec<u8>, String> {
    let signer = key
        .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
        .ok_or("the service-account key is not RSA")?;
    signer
        .sign(message)
        .map_err(|e| format!("signing the token assertion: {e}"))
}

/// `https://host[:port]/path` → (`https://host[:port]`, `/path`).
///
/// # Errors
/// A message when `uri` is not an `http(s)://` URL with a valid origin.
pub fn split_url(uri: &str) -> Result<(String, String), String> {
    let scheme_end = uri.find("://").ok_or("not an http(s) URL")? + 3;
    let path_start = uri[scheme_end..]
        .find('/')
        .map_or(uri.len(), |i| scheme_end + i);
    let origin = &uri[..path_start];
    Origin::parse(origin)?;
    let path = if path_start == uri.len() {
        "/".to_owned()
    } else {
        uri[path_start..].to_owned()
    };
    Ok((origin.to_owned(), path))
}

impl ServiceAccountKey {
    /// Parses a JSON key file read from `path` (named in messages only).
    ///
    /// # Errors
    /// A message naming `path` and the position of a parse error, never the content.
    pub fn from_json(raw: &[u8], path: &Path) -> Result<Self, String> {
        let file: KeyFile = serde_json::from_slice(raw).map_err(|e| {
            format!(
                "{}: not a service-account key file (line {}, column {})",
                path.display(),
                e.line(),
                e.column()
            )
        })?;
        let pem = Zeroizing::new(file.private_key);
        let der = parse_private_key(pem.as_bytes(), path)
            .map_err(|e| format!("{}: private_key: {e}", path.display()))?;
        let signing_key = any_supported_type(der.expose())
            .map_err(|e| format!("{}: private_key: {e}", path.display()))?;
        split_url(&file.token_uri).map_err(|e| format!("token_uri {:?}: {e}", file.token_uri))?;
        Ok(Self {
            client_email: file.client_email,
            token_uri: file.token_uri,
            project_id: file.project_id,
            signing_key,
        })
    }

    /// The signed assertion of a token request for `scope`, at `now` (Unix seconds).
    ///
    /// # Errors
    /// As [`rs256`].
    pub fn assertion(&self, scope: &str, now: u64) -> Result<String, String> {
        let header = b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = b64url(
            serde_json::json!({
                "iss": self.client_email,
                "scope": scope,
                "aud": self.token_uri,
                "iat": now,
                "exp": now + ASSERTION_SECS,
            })
            .to_string()
            .as_bytes(),
        );
        let signed = format!("{header}.{claims}");
        let signature = rs256(self.signing_key.as_ref(), signed.as_bytes())?;
        Ok(format!("{signed}.{}", b64url(&signature)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const KEY: &str =
        include_str!("../../../rustegon-security/tests/fixtures/kms/test-only-rsa2048.pem");
    const SIG: &str = include_str!(
        "../../../rustegon-security/tests/fixtures/kms/test-only-rsa2048.sig-rustegon.jwt.test.b64"
    );

    /// RSASSA-PKCS1-v1_5 is deterministic: the signer must give exactly OpenSSL's signature.
    #[test]
    fn pd_762_rs256_matches_openssl() {
        let der = parse_private_key(KEY.as_bytes(), Path::new("fixture")).unwrap();
        let key = any_supported_type(der.expose()).unwrap();
        let sig = rs256(key.as_ref(), b"rustegon.jwt.test").unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(sig),
            SIG.trim()
        );
    }

    #[test]
    fn pd_762_token_uri_splits_into_origin_and_path() {
        assert_eq!(
            split_url("https://oauth2.googleapis.com/token").unwrap(),
            (
                "https://oauth2.googleapis.com".to_owned(),
                "/token".to_owned()
            )
        );
        assert_eq!(
            split_url("http://127.0.0.1:9/x/y").unwrap(),
            ("http://127.0.0.1:9".to_owned(), "/x/y".to_owned())
        );
        assert!(split_url("oauth2.googleapis.com/token").is_err());
    }

    /// PD-764: a key file parses, its assertion has three parts with the asked claims, and a
    /// malformed file names only the position.
    #[test]
    fn pd_764_key_file_and_assertion() {
        let json = serde_json::json!({
            "type": "service_account",
            "project_id": "proj",
            "client_email": "sa@proj.iam.gserviceaccount.com",
            "private_key": KEY,
            "token_uri": "https://oauth2.googleapis.com/token",
        })
        .to_string();
        let key = ServiceAccountKey::from_json(json.as_bytes(), Path::new("sa.json")).unwrap();
        assert_eq!(key.project_id.as_deref(), Some("proj"));
        let jwt = key.assertion("s", 100).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["scope"], "s");
        assert_eq!(claims["exp"], 100 + ASSERTION_SECS);
        let err = ServiceAccountKey::from_json(b"{\"private_key\": \"secret", Path::new("sa.json"))
            .unwrap_err();
        assert!(err.contains("sa.json") && !err.contains("secret"), "{err}");
    }
}
