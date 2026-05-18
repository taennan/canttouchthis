# CantTouchThis (`ctt`)

A minimal, file-based CLI secret vault. Secrets are encrypted at rest using the [age](https://age-encryption.org) encryption format and stored in a directory you control — no daemon, no cloud sync, no service accounts.

## **WARNING!**

The creator of this project has no cryptographic or cybersecurity expertise and does not make **any** guarantees about the security of secrets stored via `ctt`. **Use at your own risk.**

## How it works

A vault is just a directory. Inside it lives:

- **`ctt-manifest`** — an encrypted index mapping each secret's human-readable name to its metadata (a randomly generated filename and a randomly generated per-secret passphrase). The manifest is protected by your master passphrase.
- **Secret files** — one file per secret, each encrypted with its own unique passphrase stored in the manifest. Filenames are random alphanumeric strings with no relation to the secret's name.

This two-layer design means:

- An attacker who gets the directory but not your master passphrase sees only an unreadable manifest and a collection of anonymously named encrypted blobs.
- An attacker who gets one decrypted secret file gains nothing about the others — each has its own independent passphrase.
- Every `write` rotates the per-secret passphrase, so old ciphertexts of the same secret cannot be decrypted with the current manifest state.

## Installation

Clone the repository and build with `cargo` to create an executable.

```sh
git clone https://github.com/taennan/canttouchthis.git canttouchthis
cd canttouchthis
cargo build --release
```

You can then make a symlink to the built binary to make it available system-wide:

```sh
sudo ln -s $(pwd)/target/release/ctt /usr/local/bin/ctt
```

Requires Rust 1.70 or later. On Linux, `arboard` (the clipboard library) requires either an X11 or Wayland display server to be running for `ctt copy` to work.

## Usage

### Create a vault

```sh
ctt new --dir ~/secrets
```

You will be prompted to enter and confirm a master passphrase. To supply one non-interactively (e.g. in a script):

```sh
ctt new --dir ~/secrets --passphrase "my master passphrase"
```

> **Keep your master passphrase safe.** There is no recovery mechanism — if you lose it, the manifest (and therefore all per-secret passphrases) is unrecoverable.

### Write a secret

```sh
ctt write --dir ~/secrets --name github-token --value ghp_abc123
```

Creates or overwrites the secret named `github-token`. The value is encrypted with a freshly generated passphrase and the manifest is updated.

### Read secrets

```sh
ctt read --dir ~/secrets --name github-token
```

Prints `github-token: ghp_abc123` to stdout. Multiple secrets can be read at once:

```sh
ctt read --dir ~/secrets --name github-token --name aws-key
```

Add `--long` to include creation and last-accessed timestamps:

```sh
ctt read --dir ~/secrets --name github-token --long
# Name    : github-token
# Value   : ghp_abc123
# Created : 2025-03-01 10:22:04 UTC
# Accessed: 2025-03-04 08:51:17 UTC
```

### Copy a secret to the clipboard

```sh
ctt copy --dir ~/secrets --name github-token
```

Decrypts the secret and places its value on the system clipboard. Only a single secret can be copied at a time. The last-accessed timestamp is updated in the manifest, identical to a `read`.

### List all secrets

```sh
ctt list --dir ~/secrets
```

Prints the names of every secret in the vault, sorted alphabetically. No values are decrypted.

### Delete secrets

```sh
ctt delete --dir ~/secrets --name github-token
```

Removes the encrypted file from disk and the entry from the manifest. Multiple secrets can be deleted at once:

```sh
ctt delete --dir ~/secrets --name github-token --name aws-key
```

## Command reference

| Command | Flags | Description |
|---|---|---|
| `new` | `--dir`, `[--passphrase]` | Create a new vault |
| `write` | `--dir`, `--name`, `--value` | Write or overwrite a secret |
| `read` | `--dir`, `--name` (repeatable), `[--long]` | Print secrets to stdout |
| `copy` | `--dir`, `--name` | Copy a secret to the clipboard |
| `list` | `--dir` | List secret names |
| `delete` | `--dir`, `--name` (repeatable) | Delete secrets |

## Vault structure

```
~/secrets/
├── ctt-manifest       # Encrypted manifest (age/scrypt, master passphrase)
├── aB3xK9mLpQ2rTvYw  # Encrypted secret (age/scrypt, per-secret passphrase)
├── fN7cZjR4sDuHqEiW  # Encrypted secret
└── ...
```

## Dependencies

| Crate | Purpose |
|---|---|
| [`age`](https://crates.io/crates/age) | File encryption (age format, scrypt KDF) |
| [`arboard`](https://crates.io/crates/arboard) | Cross-platform clipboard access |
| [`clap`](https://crates.io/crates/clap) | CLI argument parsing |
| [`serde`](https://crates.io/crates/serde) + [`serde_json`](https://crates.io/crates/serde_json) | Manifest serialization |
| [`chrono`](https://crates.io/crates/chrono) | Timestamps |
| [`rand`](https://crates.io/crates/rand) | Random filename and passphrase generation |
| [`rpassword`](https://crates.io/crates/rpassword) | Secure passphrase prompting (no terminal echo) |

## Security notes

- The master passphrase is never stored anywhere. It is used only transiently to decrypt the manifest in memory.
- Secret names are stored only inside the encrypted manifest. Directory listings reveal only random-looking filenames.
- `ctt copy` writes the secret value to the OS clipboard. Other applications with clipboard access can read it. Clear your clipboard after use.
- `ctt read` and `ctt write` accept the passphrase interactively via a hidden prompt. Passing `--passphrase` on `ctt new` will expose it in your shell history — avoid this in sensitive environments.
- This tool provides no protection against a compromised operating system or a malicious process with access to your terminal session.

## License

This project is licensed under the [Unlicense](./UNLICENSE).
