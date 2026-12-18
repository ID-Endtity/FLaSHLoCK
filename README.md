# FlashLock

FlashLock encrypts and decrypts files in a selected directory using a password.
The packaged console app includes Python. Running from source requires Python
3.10 or later and the dependencies listed below.

This is an educational project for understanding how file encryption works from
the inside (salt → PBKDF2 → key → AES + HMAC). For real secrets, use VeraCrypt.

## FlashLock 2.1.0 for Mac with Apple silicon

`FlashLock-2.1.0-macOS-arm64.zip` runs on Macs with an Apple M-series chip.
Unzip it, open **FlashLock.app**, and choose the folder you want to encrypt or
decrypt. Python is included. To check your Mac, open **Apple menu → About This
Mac** and look for **Apple M…** under **Chip**.

| Your device | Which build to use |
|---|---|
| Mac with Apple silicon (M-series) | Use the `macOS-arm64.zip` release above. Tested on macOS 27.2.1. |
| Mac with an Intel processor | Requires a separate macOS `x86_64` build. This release contains only the Apple silicon app. |
| Windows 11 PC | Requires the separate Windows `.exe`. See the [Windows build instructions](#windows). |

## Features

- **Encrypt / Decrypt** — Encrypt processes eligible files in the working
  directory and its subfolders. Decrypt restores their contents and names.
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
- **Password management** — the Change Password button opens a choice between
  Change and Reset. Both actions require decrypting the files first.
- **Password change** — checks the current password and saves a new one.
- **Password reset** — removes the saved password configuration (marker and
  salt), after the files have been decrypted.
- **Metadata preserved** — file permissions and symbolic links are restored
  after decryption.
- **Filename conflicts** — if a restored filename is already taken, FlashLock
  appends a number before the extension, for example `report (1).pdf`.
- **Service files protected** — hidden files/folders, the program itself, the
  salt and the marker are never encrypted; foreign `.enc` files don't break
  decryption.

## Feature status

| Feature | Status | Notes |
|---|---|---|
| File encryption and decryption | ✅ Implemented | Files become `.enc`; decryption restores their contents and names. |
| File-name hiding | ✅ Implemented | File names are stored as Fernet tokens. |
| Password verification | ✅ Implemented | An HMAC marker is stored; the password itself is not. |
| Password state after restart | ✅ Implemented | Presence of the marker indicates that a password was set. |
| Password reset | ✅ Implemented | Removes the marker and salt after verifying the current password and checking for file or folder names encrypted with its key. Foreign `.enc` files are ignored. |
| Service-file protection | ✅ Implemented | Skips hidden files/folders, known program files, and `.enc` files during encryption. |
| Foreign `.enc` files | ✅ Implemented | Files whose token is not valid for this key are skipped during decryption. |
| Metadata restoration | ✅ Implemented | Regular-file permissions and timestamps, plus symbolic links, are restored. |
| Secure deletion | ⚠️ Best effort | The original is overwritten before removal; SSD/USB wear-leveling prevents a guarantee. |
| Password change | ✅ Implemented | Requires the current password and no encrypted files; files stay decrypted afterward. |
| Automated tests | ✅ Present | Pytest covers the backend, password changes, CLI commands, and GUI callbacks. See the [function-by-function test matrix](docs/test-matrix.md). |
| Windows executable | Verified on Python 3.10 | The GUI started from source, CLI and frontend tests passed, and the packaged executable encrypted and restored a binary file. [GitHub Actions run for `ab2ae6d`](https://github.com/ID-Endtity/FLaSHLoCK/actions/runs/50328889684) |
| macOS console executable | Verified on Apple Silicon | Built with Python 3.14.7 and PyInstaller 6.22.3. The executable restored all 256 sample bytes using an explicit working directory. |
| Folder-name encryption | ✅ Implemented | Visible subfolder names are encrypted. The directory structure stays visible. |
| CLI | ✅ Implemented | See the command-line section below. |

To check the tests locally:

```bash
pytest -v
```

## How it works

```
password + salt --PBKDF2-HMAC-SHA256 (200k iterations)--> Fernet key
each file: Fernet (AES-128-CBC + HMAC-SHA256) -> <random-name>.enc
```

The salt (`.flashlock_salt`) and marker (`.flashlock_marker`) sit openly in the
directory; the password lives only in your head. No password = no data, forever.

## Setup

- Use Python 3.10 or later. The GUI also requires Tkinter. Run
  `python -m tkinter` from a desktop terminal to check that a test window opens.

```bash
python -m pip install -r requirements.txt
```

Build scripts are in [config/](config/), automated tests in
[tests/](tests/), and the API reference and user-guide images in [docs/](docs/).
Project dependencies are listed in the root `requirements.txt`.

When running from source, FlashLock skips its own configuration, tests,
documentation and build output. Folders named `config`, `tests` or `docs` in
a separate data directory can still be encrypted. For manual experiments,
use `-d PATH` with a dedicated folder.

## Run from source

```bash
python flashlock_cli.py
```

This opens the terminal menu. Choose **Open graphical interface** to launch the
Tkinter frontend. You can also run a CLI command directly, for example
`python flashlock_cli.py status`.

Press **Encrypt**, type a password (8+ chars; twice the first time), then
**Decrypt** with the same password.

## Use from the terminal (CLI)

FlashLock uses its application directory by default. From the source folder,
use `python flashlock_cli.py <command>`.

```bash
python flashlock_cli.py status
python flashlock_cli.py encrypt
python flashlock_cli.py decrypt
python flashlock_cli.py change-password
python flashlock_cli.py reset-password
```

Use `--directory PATH` (or `-d PATH`) to work on an existing directory.
The files, salt, and password marker all live in that directory.

```bash
python flashlock_cli.py status --directory "./demo files"
python flashlock_cli.py encrypt --directory "./demo files"
python flashlock_cli.py decrypt --directory "./demo files"
```

Running `python flashlock_cli.py --directory "./demo files"` opens the menu
for that directory. The GUI uses the same directory if opened from that menu.

### Example session

Start in the source folder. These macOS shell commands create a fresh demo
directory, write one note, and open the menu for that directory.

```bash
mkdir flashlock-demo && printf 'Sample note\n' > flashlock-demo/notes.txt
python flashlock_cli.py -d flashlock-demo
```

**1. Check the directory.** The menu shows which folder FlashLock will use.
Enter `0` to return to the shell for the commands below.

![FlashLock terminal menu with the demo folder and actions 0 through 6](docs/screenshots/menu.png)

**2. Encrypt the note.** Run `python flashlock_cli.py encrypt -d flashlock-demo`
and enter the same new password twice. Run `python flashlock_cli.py status -d flashlock-demo`
to check that the folder contains encrypted files.

![First-time password prompts, one encrypted file, and status reporting encrypted files present](docs/screenshots/encrypt.png)

**3. Restore and read it.** Run `python flashlock_cli.py decrypt -d flashlock-demo`
with the same password. Use `cat flashlock-demo/notes.txt` to read the restored note.

![Decryption restores one file and cat displays the original text, Sample note](docs/screenshots/decrypt.png)

Passwords are entered through a hidden prompt and are not placed in shell
history. On first encryption, the CLI asks for a new password and confirmation.
Reset removes the password marker and salt once all FlashLock files and folders
for this password have been decrypted. Use `reset-password --yes` to skip its
confirmation prompt.

## Change or reset the password

1. Click **Decrypt** and enter the current password. Wait for successful decryption.
2. Click **Change Password** to open **Change / Reset**.
3. Choose **Change** to enter the current password, a new password of at least
   8 characters, and the new password again. The new password must differ from
   the current one. Click **Change password** or press Enter to submit.
4. After a successful change, files remain decrypted. Click **Encrypt** separately
   and use the new password to protect them again.

**Reset** asks for confirmation and removes the marker and salt once the files
and folders protected by this password are decrypted. The next Encrypt operation asks you to set a password
again. Reset does not recover a forgotten password or decrypt files.
**Cancel** closes the dialog without changing the password.

The interface checks that the new password and its confirmation match. The
backend independently verifies the current password, new password policy, and
absence of entries encrypted with the current key. Both interfaces ignore unrelated .enc files during
password changes. Reset includes a Show password checkbox. At the CLI
confirmation prompt, only y or yes confirms reset. Enter cancels it.
The backend writes the replacement marker to a temporary file
before replacing the existing marker; a failed replacement leaves the old marker
available. The existing salt is retained during a password change.

## Run the tests

```bash
pytest -v
```

## Code documentation

Open the [HTML API reference](docs/index.html) in a browser. Python’s pydoc
generated it from the Google-style docstrings in the backend, CLI, and GUI.

## Build a standalone app (optional)

### macOS

Extract the Mac release ZIP in Finder and double-click **FlashLock.app**. Choose the
folder containing the files you want to process. The main window shows that folder.
The ZIP contains the Python runtime and Tk. Keep the ZIP intact when transporting
the release on a FAT or exFAT drive, then extract the app on the Mac.
The local build is ad-hoc signed and has not been notarized by Apple.

To build it from source on a Mac, install the project dependencies and PyInstaller
in the same environment, then run the build script:

```bash
python -m pip install -r requirements.txt pyinstaller
./config/build.sh
```

The build produces `dist/FlashLock.app` and an architecture-specific ZIP.
On Apple Silicon the archive is `dist/FlashLock-macOS-arm64.zip`. You can also
run CLI commands using the same app:

```bash
mkdir -p flashlock-demo
./dist/FlashLock.app/Contents/MacOS/FlashLock status -d ./flashlock-demo
```

### Windows

Build from the source directory on Windows, then keep the executable and its
supporting files together:

```powershell
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --name FlashLock flashlock_cli.py
.\dist\FlashLock\FlashLock.exe status
```

## Security notes

- This is a learning project, not production security — use VeraCrypt for real data.
- A forgotten password means the data is unrecoverable.
- The directory structure is still visible. The working folder itself, hidden
  entries and `.app` bundles keep their names.
- Encrypted names are longer than the originals. The file system can reject
  them if they exceed its name or path length limits.
- Keep encrypted names unchanged. If a valid encrypted file is found under
  an unrecognized name in a scanned folder, restore its original encrypted
  name from a backup. The program cannot reconstruct a lost name.
- Keep backups of both metadata files. Files moved outside the scanned tree,
  damaged tokens and excluded folders may evade detection.
- For hard links, only the selected entry is removed. Other names may still
  expose plaintext. Restored files are independent copies.

## Platform checks

Run python -m pytest -q -rs to see skipped filesystem checks. Native links
require filesystem support and sufficient permissions. Windows CI runs the
entire suite. The optional Windows packaging check also needs pywinpty.
