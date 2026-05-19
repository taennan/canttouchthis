//!
//! # CantTouchThis
//!
//! CLI tool for keeping secrets out of reach
//!
//! Examples:
//! ```sh
//! # Create new vault
//! ctt new --dir <path/to/vault/dir> [--passphrase <custom-passphrase>]
//!
//! # List names of secrets in vault
//! ctt list --dir <path/to/vault/dir>
//!
//! # Output secrets to stdout
//! ctt read --name <secret-name-a> --name <secret-name-b> --dir <path/to/vault/dir> [--long]
//!
//! # Copy secret to clipboard
//! ctt copy --name <secret-name> --dir <path/to/vault/dir>
//!
//! # Write secrets
//! ctt write --name <secret-name> --value <secret-value> --dir <path/to/vault/dir>
//!
//! # Delete secrets
//! ctt delete --name <secret-name-a> --name <secret-name-b> --dir <path/to/vault/dir>
//! ```

use age::secrecy::SecretString;
use arboard::Clipboard;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use rand::distr::{Alphanumeric, SampleString};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

// ─── Constants ────────────────────────────────────────────────────────────────

const MANIFEST_FILENAME: &str = "ctt-manifest";

// ─── Domain types ─────────────────────────────────────────────────────────────

/// Metadata stored in the manifest for each secret.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct SecretMeta {
    /// Random filename used on disk — intentionally unrelated to the secret's name.
    filename: String,
    /// The auto-generated passphrase used to encrypt this secret's file.
    passphrase: String,
    created: DateTime<Utc>,
    accessed: DateTime<Utc>,
}

/// The manifest that lives at `<vault>/ctt-manifest` (itself encrypted).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Manifest {
    /// Map from secret name → metadata (including per-secret passphrase).
    secrets: HashMap<String, SecretMeta>,
    created: DateTime<Utc>,
    accessed: DateTime<Utc>,
}

impl Manifest {
    fn new() -> Self {
        let now = Utc::now();
        Self {
            secrets: HashMap::new(),
            created: now,
            accessed: now,
        }
    }
}

/// A fully decrypted secret value with its timestamps.
#[derive(Clone, Debug)]
pub struct Secret {
    pub name: String,
    pub value: String,
    pub created: DateTime<Utc>,
    pub accessed: DateTime<Utc>,
}

// ─── Error type ───────────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum Error {
    VaultAlreadyExists(PathBuf),
    VaultNotFound(PathBuf),
    ManifestNotFound(PathBuf),
    InvalidManifest(String),
    SecretNotFound(String),
    WrongPassphrase,
    Io(String),
    Encrypt(String),
    Decrypt(String),
    Clipboard(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::VaultAlreadyExists(p) => write!(f, "Vault already exists at: {}", p.display()),
            Error::VaultNotFound(p) => write!(f, "Vault directory not found: {}", p.display()),
            Error::ManifestNotFound(p) => write!(f, "Manifest not found at: {}", p.display()),
            Error::InvalidManifest(e) => write!(f, "Invalid manifest: {e}"),
            Error::SecretNotFound(name) => write!(f, "Secret not found: {name}"),
            Error::WrongPassphrase => write!(f, "Wrong passphrase"),
            Error::Io(e) => write!(f, "IO error: {e}"),
            Error::Encrypt(e) => write!(f, "Encryption error: {e}"),
            Error::Decrypt(e) => write!(f, "Decryption error: {e}"),
            Error::Clipboard(e) => write!(f, "Clipboard error: {e}"),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

// ─── Encryption helpers ───────────────────────────────────────────────────────

/// Encrypt `plaintext` with `passphrase` and return binary ciphertext bytes.
fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, Error> {
    let secret = SecretString::from(passphrase.to_owned());
    let recipient = age::scrypt::Recipient::new(secret);
    age::encrypt(&recipient, plaintext).map_err(|e| Error::Encrypt(e.to_string()))
}

/// Decrypt `ciphertext` with `passphrase` and return the plaintext bytes.
fn decrypt(ciphertext: &[u8], passphrase: &str) -> Result<Vec<u8>, Error> {
    let secret = SecretString::from(passphrase.to_owned());
    let identity = age::scrypt::Identity::new(secret);
    age::decrypt(&identity, ciphertext).map_err(|e| match e {
        age::DecryptError::DecryptionFailed => Error::WrongPassphrase,
        other => Error::Decrypt(other.to_string()),
    })
}

// ─── Passphrase generation ────────────────────────────────────────────────────

/// Generate a random alphanumeric string of `len` characters.
fn generate_random_string(len: usize) -> String {
    Alphanumeric.sample_string(&mut rand::rng(), len)
}

// ─── Vault paths ──────────────────────────────────────────────────────────────

fn manifest_path<P: AsRef<Path>>(vault_dir: P) -> PathBuf {
    vault_dir.as_ref().join(MANIFEST_FILENAME)
}

// ─── Core vault operations ────────────────────────────────────────────────────

fn check_vault_exists<P>(path: P) -> Result<(), Error>
where
    P: AsRef<Path>,
{
    let path = path.as_ref();
    if !path.exists() {
        return Ok(());
    }

    // Allow the directory to exist but require it to be empty.
    let has_manifest = path
        .read_dir()
        .map_err(|err| Error::Io(err.to_string()))?
        .map(|entry| match entry {
            Ok(entry) => Ok(entry.file_name() == MANIFEST_FILENAME),
            Err(err) => Err(Error::Io(err.to_string())),
        })
        .any(|value| value.is_ok_and(|v| v));

    if has_manifest {
        Err(Error::VaultAlreadyExists(path.to_path_buf()))
    } else {
        Ok(())
    }
}

/// Create a new, empty vault at `path`.
///
/// - Creates the directory (error if it already exists and is non-empty).
/// - Writes an encrypted, empty manifest.
/// - Prompts for a master passphrase if one is not supplied.
fn create_vault<P>(path: P, passphrase: &str) -> Result<(), Error>
where
    P: AsRef<Path>,
{
    let path = path.as_ref();

    //std::fs::create_dir_all(path)?;
    let manifest = Manifest::new();
    write_manifest(path, &manifest, passphrase)?;

    println!("Vault created at: {}", path.display());
    Ok(())
}

/// Read and decrypt the manifest from `vault_dir`.
fn open_manifest<P>(vault_dir: P, passphrase: &str) -> Result<Manifest, Error>
where
    P: AsRef<Path>,
{
    let vault_dir = vault_dir.as_ref();
    if !vault_dir.exists() {
        return Err(Error::VaultNotFound(vault_dir.to_path_buf()));
    }

    let manifest_path = manifest_path(vault_dir);
    if !manifest_path.exists() {
        return Err(Error::ManifestNotFound(manifest_path));
    }

    let ciphertext = std::fs::read(&manifest_path)?;
    let plaintext = decrypt(&ciphertext, passphrase)?;
    let manifest: Manifest =
        serde_json::from_slice(&plaintext).map_err(|e| Error::InvalidManifest(e.to_string()))?;

    Ok(manifest)
}

/// Serialize and encrypt `manifest`, writing it back to disk.
fn write_manifest<P>(vault_dir: P, manifest: &Manifest, passphrase: &str) -> Result<(), Error>
where
    P: AsRef<Path>,
{
    let plaintext =
        serde_json::to_vec(manifest).map_err(|e| Error::InvalidManifest(e.to_string()))?;
    let ciphertext = encrypt(&plaintext, passphrase)?;
    std::fs::write(manifest_path(vault_dir), ciphertext)?;
    Ok(())
}

/// List the names of all secrets stored in the vault.
fn list_secrets<P>(vault_dir: P, passphrase: &str) -> Result<Vec<String>, Error>
where
    P: AsRef<Path>,
{
    let manifest = open_manifest(&vault_dir, passphrase)?;
    let mut names: Vec<String> = manifest.secrets.keys().cloned().collect();
    names.sort();
    Ok(names)
}

/// Read one or more named secrets from the vault.
///
/// Updates the `accessed` timestamp in the manifest for each retrieved secret.
fn read_secrets<P>(vault_dir: P, names: &[String], passphrase: &str) -> Result<Vec<Secret>, Error>
where
    P: AsRef<Path>,
{
    let vault_dir = vault_dir.as_ref();
    let mut manifest = open_manifest(vault_dir, passphrase)?;
    let now = Utc::now();

    let mut results = Vec::new();

    for name in names {
        let meta = manifest
            .secrets
            .get_mut(name)
            .ok_or_else(|| Error::SecretNotFound(name.clone()))?;

        let secret_path = vault_dir.join(&meta.filename);
        let ciphertext = std::fs::read(&secret_path)?;
        let plaintext = decrypt(&ciphertext, &meta.passphrase)?;
        let value = String::from_utf8(plaintext)
            .map_err(|_| Error::InvalidManifest("secret is not valid UTF-8".into()))?;

        let created = meta.created;
        let accessed = meta.accessed;
        meta.accessed = now;

        results.push(Secret {
            name: name.clone(),
            value,
            created,
            accessed,
        });
    }

    // Persist updated `accessed` timestamps.
    write_manifest(vault_dir, &manifest, passphrase)?;

    Ok(results)
}

/// Write a secret into the vault (insert or overwrite).
///
/// - Generates a fresh per-secret passphrase each time.
/// - Updates the manifest accordingly.
fn write_secret<P>(vault_dir: P, name: &str, value: &str, passphrase: &str) -> Result<(), Error>
where
    P: AsRef<Path>,
{
    let vault_dir = vault_dir.as_ref();
    let mut manifest = open_manifest(vault_dir, passphrase)?;
    let now = Utc::now();

    // Generate a new per-secret passphrase (rotate on every write for forward-secrecy).
    let secret_passphrase = generate_random_string(32);

    // Preserve the existing filename when overwriting so the inode doesn't shift;
    // generate a fresh random one for brand-new secrets.
    let existing = manifest.secrets.get(name).cloned();
    let filename = existing
        .as_ref()
        .map(|m| m.filename.clone())
        .unwrap_or_else(|| generate_random_string(16));

    let ciphertext = encrypt(value.as_bytes(), &secret_passphrase)?;
    std::fs::write(vault_dir.join(&filename), ciphertext)?;

    let created = existing.as_ref().map(|m| m.created).unwrap_or(now);

    manifest.secrets.insert(
        name.to_string(),
        SecretMeta {
            filename,
            passphrase: secret_passphrase,
            created,
            accessed: now,
        },
    );
    manifest.accessed = now;

    write_manifest(vault_dir, &manifest, passphrase)?;
    Ok(())
}

/// Delete one or more named secrets from the vault.
///
/// Removes both the encrypted file on disk and the entry from the manifest.
fn delete_secrets<P>(vault_dir: P, names: &[String], passphrase: &str) -> Result<(), Error>
where
    P: AsRef<Path>,
{
    let vault_dir = vault_dir.as_ref();
    let mut manifest = open_manifest(vault_dir, passphrase)?;

    for name in names {
        let meta = manifest
            .secrets
            .remove(name)
            .ok_or_else(|| Error::SecretNotFound(name.clone()))?;

        let secret_path = vault_dir.join(&meta.filename);
        // Ignore a missing file — the manifest entry is the source of truth.
        if secret_path.exists() {
            std::fs::remove_file(&secret_path)?;
        }
    }

    manifest.accessed = Utc::now();
    write_manifest(vault_dir, &manifest, passphrase)?;
    Ok(())
}

/// Decrypt a single secret and place its value on the system clipboard.
///
/// Updates the `accessed` timestamp in the manifest.
fn copy_secret_to_clipboard<P>(vault_dir: P, name: &str, passphrase: &str) -> Result<(), Error>
where
    P: AsRef<Path>,
{
    // read_secrets handles manifest open, decrypt, and timestamp update.
    let secrets = read_secrets(vault_dir, &[name.to_string()], passphrase)?;
    let secret = &secrets[0];

    let mut clipboard = Clipboard::new().map_err(|e| Error::Clipboard(e.to_string()))?;
    clipboard
        .set_text(&secret.value)
        .map_err(|e| Error::Clipboard(e.to_string()))?;

    Ok(())
}

// ─── Passphrase prompting ─────────────────────────────────────────────────────

fn prompt_passphrase(prompt: &str) -> Result<String, Error> {
    rpassword::prompt_password(prompt).map_err(|error| Error::Io(error.to_string()))
}

fn prompt_new_passphrase() -> Result<String, Error> {
    let pass = prompt_passphrase("Enter new vault passphrase: ")?;
    let confirm = prompt_passphrase("Confirm passphrase: ")?;
    if pass != confirm {
        eprintln!("Passphrases do not match.");
        std::process::exit(1);
    }
    Ok(pass)
}

// ─── CLI definition ───────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "ctt",
    about = "CantTouchThis – encrypted secret vault",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new vault directory with an empty encrypted manifest.
    New {
        /// Path to the vault directory.
        #[arg(short, long)]
        dir: PathBuf,
        /// Master passphrase for the vault (will prompt if omitted).
        #[arg(short, long)]
        passphrase: Option<String>,
    },
    /// List the names of all secrets stored in the vault.
    List {
        /// Path to the vault directory.
        #[arg(short, long)]
        dir: PathBuf,
    },
    /// Read one or more secrets from the vault.
    Read {
        /// Name(s) of the secret(s) to read (repeatable: --name a --name b).
        #[arg(short, long = "name", required = true)]
        names: Vec<String>,
        /// Path to the vault directory.
        #[arg(short, long)]
        dir: PathBuf,
        /// Show full metadata (created / last-accessed timestamps).
        #[arg(short, long)]
        long: bool,
    },
    /// Copy a single secret's value to the system clipboard.
    Copy {
        /// Name of the secret to copy.
        #[arg(short, long)]
        name: String,
        /// Path to the vault directory.
        #[arg(short, long)]
        dir: PathBuf,
    },
    /// Write (create or overwrite) a secret in the vault.
    Write {
        /// Name of the secret.
        #[arg(short, long)]
        name: String,
        /// Value of the secret.
        #[arg(short, long)]
        value: String,
        /// Path to the vault directory.
        #[arg(short, long)]
        dir: PathBuf,
    },
    /// Delete one or more secrets from the vault.
    Delete {
        /// Name(s) of the secret(s) to delete (repeatable: --name a --name b).
        #[arg(short, long = "name", required = true)]
        names: Vec<String>,
        /// Path to the vault directory.
        #[arg(short, long)]
        dir: PathBuf,
    },
}

// ─── Entry point ──────────────────────────────────────────────────────────────

fn main() {
    let cli = Cli::parse();

    if let Err(e) = run(cli) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Error> {
    match cli.command {
        // ── new ──────────────────────────────────────────────────────────────
        Command::New { dir, passphrase } => {
            check_vault_exists(&dir)?;
            let pass = match passphrase {
                Some(p) => p,
                None => prompt_new_passphrase()?,
            };
            create_vault(&dir, &pass)?;
        }
        // ── list ─────────────────────────────────────────────────────────────
        Command::List { dir } => {
            let pass = prompt_passphrase("Vault passphrase: ")?;
            let names = list_secrets(&dir, &pass)?;

            println!(
                "Vault contains {} secret{}",
                names.len(),
                if names.len() != 1 { "s" } else { "" }
            );
            for name in &names {
                println!("{name}");
            }
        }
        // ── read ─────────────────────────────────────────────────────────────
        Command::Read { names, dir, long } => {
            let pass = prompt_passphrase("Vault passphrase: ")?;
            let secrets = read_secrets(&dir, &names, &pass)?;
            for secret in &secrets {
                if long {
                    println!("Name   : {}", secret.name);
                    println!("Value  : {}", secret.value);
                    println!(
                        "Created: {}",
                        secret.created.format("%Y-%m-%d %H:%M:%S UTC")
                    );
                    println!(
                        "Accessed: {}",
                        secret.accessed.format("%Y-%m-%d %H:%M:%S UTC")
                    );
                    println!();
                } else {
                    println!("{}: {}", secret.name, secret.value);
                }
            }
        }
        // ── copy ─────────────────────────────────────────────────────────────
        Command::Copy { name, dir } => {
            let pass = prompt_passphrase("Vault passphrase: ")?;
            copy_secret_to_clipboard(&dir, &name, &pass)?;
            println!("Secret '{name}' copied to clipboard.");
        }
        // ── write ─────────────────────────────────────────────────────────────
        Command::Write { name, value, dir } => {
            let pass = prompt_passphrase("Vault passphrase: ")?;
            write_secret(&dir, &name, &value, &pass)?;
            println!("Secret '{name}' written.");
        }
        // ── delete ────────────────────────────────────────────────────────────
        Command::Delete { names, dir } => {
            let pass = prompt_passphrase("Vault passphrase: ")?;
            delete_secrets(&dir, &names, &pass)?;
            println!(
                "Deleted {} secret{}.",
                names.len(),
                if names.len() == 1 { "" } else { "s" }
            );
        }
    }

    Ok(())
}
