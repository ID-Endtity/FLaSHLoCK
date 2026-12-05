# FlashLock

File encryption — encrypts and decrypts the files in a directory behind a
password. Runs on macOS and Windows without installing Python or needing admin
rights.

This is an educational project for understanding how file encryption works from
the inside (salt → PBKDF2 → key → AES + HMAC). For real secrets, use VeraCrypt.

## Features

- **Encrypt / Decrypt** — Encrypt turns every file in the program's own
  directory into a `.enc` blob; Decrypt restores them.
- **Filename encryption** — file names are hidden too. Each file's on-disk name
  becomes a random-looking Fernet token, so the list of files reveals nothing.
- **Folder name encryption** — Encrypt also renames visible subfolders,
  including nested and empty folders, using encrypted names ending in
  `.dir.enc`. Decrypt restores their original names.
- **Password check** — a `.flashlock_marker` file (an HMAC tag keyed by the
  derived key) verifies the password before any operation. The password itself
  is never stored.
- **Remembered across restarts** — the program detects the marker and asks for
  the existing password instead of setting a new one.
- **Password reset** — resets the password to empty (removes the marker and
  salt), after the files have been decrypted.
- **Metadata preserved** — file permissions and symbolic links are restored
  after decryption.
- **Service files protected** — hidden files/folders, the program itself, the
  salt and the marker are never encrypted; foreign `.enc` files don't break
  decryption.

## How it works

```
password + salt --PBKDF2-HMAC-SHA256 (200k iterations)--> Fernet key
each file: Fernet (AES-128-CBC + HMAC-SHA256) -> <random-name>.enc
```

The salt (`.flashlock_salt`) and marker (`.flashlock_marker`) sit openly in the
directory; the password lives only in your head. No password = no data, forever.

## Setup

- Python 3.10+ (from python.org — Homebrew's build on macOS lacks tkinter)

```bash
pip install -r requirements.txt
```

## Run from source

```bash
python flashlock_frontend.py
```

Press **Encrypt**, type a password (8+ chars; twice the first time), then
**Decrypt** with the same password.

## Run the tests

```bash
pytest test_backend.py -v
```

## Build a standalone app (optional)

```bash
# macOS — produces a symlink-free, portable app via build.sh
./build.sh
# or manually:
pyinstaller --windowed --name FlashLock flashlock_frontend.py

# Windows
pyinstaller --windowed --name flashlock flashlock_frontend.py
```

## Security notes

- This is a learning project, not production security — use VeraCrypt for real data.
- A forgotten password means the data is unrecoverable.
- The directory structure is still visible. The working folder itself, hidden
  entries and `.app` bundles keep their names.
- Encrypted names are longer than the originals. The file system can reject
  them if they exceed its name or path length limits.
