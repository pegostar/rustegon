// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon key kms-wrap | kms-check` (security.md §6.1, PD-762): the KMS-wrapped KEK of a
//! node whose `storage.encryption_key_provider` is a KMS; `rustegon key rotate` (§6.2,
//! PD-763): the node's online KEK rotation (`AdminService.RotateKek`).
//!
//! Both read `[storage]` of the node's own `rustegon.toml` (`--config`), so the provider, KMS
//! key, address and credentials file are exactly those the node will use. `kms-wrap` encrypts
//! the node's current key file (`--from-file`, the move from `file` to a KMS: no DEK is
//! rewrapped) or a new key (`--generate`, for a node without data; it is never written in
//! clear), checks that the KMS decrypts it back, and writes `encryption_key_wrapped_file` (or
//! `--out`), owner-only, refusing to overwrite. `kms-check` does what the node does at start
//! and prints the KEK id.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::{Args, Subcommand};
use rustegon_common::settings::Settings as _;
use rustegon_net::http::HttpIo;
use rustegon_security::kms::{self, KmsIo};
use rustegon_sim_api::{FileSystem, OsRng, StdFileSystem};
use rustegon_storage::{
    encryption::{FileKekProvider, KekProvider as _, SecretKey},
    settings::StorageSettings,
};

use rustegon_proto::v1::{RotateKekRequest, admin_service_client::AdminServiceClient};

use crate::{
    client::{Client, ConnArgs},
    output::{CliError, CliResult, err, fail, io_err, out},
};

/// `rustegon key …`.
#[derive(Debug, Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    command: KeyCommand,
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Wrap a KEK with the KMS configured in `[storage]` of the node's rustegon.toml and write
    /// `storage.encryption_key_wrapped_file`.
    KmsWrap {
        /// The node's rustegon.toml.
        #[arg(long, value_name = "PATH")]
        config: PathBuf,
        /// The node's current KEK file (moving a node from the file provider to the KMS).
        #[arg(long, value_name = "PATH", required_unless_present = "generate")]
        from_file: Option<PathBuf>,
        /// A new random KEK, for a node without data.
        #[arg(long, conflicts_with = "from_file")]
        generate: bool,
        /// Where to write (default: `storage.encryption_key_wrapped_file`).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Decrypt the wrapped KEK with the KMS, as the node does at start, and print its id.
    KmsCheck {
        /// The node's rustegon.toml.
        #[arg(long, value_name = "PATH")]
        config: PathBuf,
    },
    /// Rotate the node's KEK online to the key its rustegon.toml now names in `[storage]`
    /// (stage the new key and edit the file first). On a cluster, run it against each node.
    Rotate {
        #[command(flatten)]
        conn: ConnArgs,
    },
}

/// `[storage]` of `config`, validated as the node validates it, with a KMS provider.
fn storage_of(config: &Path) -> CliResult<StorageSettings> {
    let text = std::fs::read_to_string(config).map_err(|e| io_err(config.display(), &e))?;
    let mut table: toml::Table =
        toml::from_str(&text).map_err(|e| CliError(format!("{}: {e}", config.display())))?;
    let storage = table
        .remove("storage")
        .unwrap_or_else(|| toml::Value::Table(toml::Table::new()));
    let settings: StorageSettings = storage
        .try_into()
        .map_err(|e| CliError(format!("{}: [storage]: {e}", config.display())))?;
    settings
        .validate()
        .map_err(|e| CliError(format!("{}: {e}", config.display())))?;
    if !settings.kek_from_kms() {
        return fail(format!(
            "{}: storage.encryption_key_provider is {:?}, not a KMS provider (vault, aws-kms, \
             azure-kv, gcp-kms, dpapi) with encryption = aes-256-gcm",
            config.display(),
            settings.encryption_key_provider
        ));
    }
    Ok(settings)
}

fn io() -> KmsIo {
    KmsIo {
        fs: Arc::new(StdFileSystem),
        http: HttpIo::production(),
    }
}

fn rgn(e: &rustegon_common::Error) -> CliError {
    CliError(format!("RGN-{} {e}", e.code() as u16))
}

/// Runs `rustegon key …`.
///
/// # Errors
/// Configuration, KMS and file errors.
pub fn run_key(args: KeyArgs) -> CliResult<()> {
    match args.command {
        KeyCommand::Rotate { conn } => {
            let client = Client::connect(&conn)?;
            let mut admin = AdminServiceClient::new(client.channel());
            let r = client
                .call(admin.rotate_kek(client.request(RotateKekRequest {})))?
                .into_inner();
            out(&if r.rotated {
                format!("KEK rotated: {} -> {}", r.previous_kek_id, r.kek_id)
            } else {
                format!("KEK {} already active; nothing to rotate", r.kek_id)
            })
        }
        KeyCommand::KmsWrap {
            config,
            from_file,
            generate,
            out: target,
        } => {
            let settings = storage_of(&config)?;
            let key = match (&from_file, generate) {
                (Some(path), _) => FileKekProvider::open(&StdFileSystem, path)
                    .map_err(|e| CliError(format!("{}: {e}", path.display())))?
                    .local_key()
                    .clone(),
                (None, true) => {
                    err("a new KEK: use the wrapped file only for a node without data");
                    SecretKey::generate(&OsRng)
                }
                (None, false) => return fail("give --from-file or --generate"),
            };
            let kms = kms::client(&settings, &io()).map_err(|e| rgn(&e))?;
            let wrapped = kms::wrap_kek(&settings, kms.as_ref(), &key).map_err(|e| rgn(&e))?;
            // The file is only useful if the KMS gives the key back: check before writing.
            let kek = kms::unwrap_kek(&wrapped, kms.as_ref()).map_err(|e| rgn(&e))?;
            let path =
                target.unwrap_or_else(|| PathBuf::from(&settings.encryption_key_wrapped_file));
            let json = serde_json::to_vec_pretty(&wrapped)
                .map_err(|e| CliError(format!("wrapped key: {e}")))?;
            StdFileSystem
                .create_new_private(&path)
                .and_then(|mut f| {
                    f.append(&json)?;
                    f.append(b"\n")?;
                    f.sync_data()
                })
                .map_err(|e| io_err(path.display(), &e))?;
            out(&format!(
                "wrote {} ({} key {:?}); KEK id {}",
                path.display(),
                settings.encryption_key_provider,
                settings.kms.key,
                kek.key_id()
            ))
        }
        KeyCommand::KmsCheck { config } => {
            let settings = storage_of(&config)?;
            let kek = kms::load_kek(&settings, &io()).map_err(|e| rgn(&e))?;
            out(&format!(
                "{} decrypted {}; KEK id {}",
                settings.encryption_key_provider,
                settings.encryption_key_wrapped_file,
                kek.key_id()
            ))
        }
    }
}
