"""FlashLock backend — вся логика шифрования, без интерфейса.

Фронтенд (frontend.py) запрашивает и проверяет пароль, а затем вызывает
backend.encrypt() или backend.decrypt(). Всё остальное находится здесь.
"""

import base64
import errno
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import count
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

SALT_FILE = ".flashlock_salt"      # файл с солью (16 случайных байт)
MARKER_FILE = ".flashlock_marker"  # файл-маркер для проверки пароля
DIRECTORY_SUFFIX = ".dir.enc"
# фиксированная строка, из которой считается маркер
MARKER_MSG = b"flashlock-v1"
# сколько раз PBKDF2 повторяет хеш (защита от перебора пароля)
ITERATIONS = 200_000
_working_directory: ContextVar[Optional[str]] = ContextVar(
    "working_directory", default=None)
SOURCE_MODULES = (
    "flashlock_cli.py", "flashlock_frontend.py", "flashlock_backend.py",
)

PROTECTED_NAMES = {
    SALT_FILE,
    MARKER_FILE,
    "flashlock", "flashlock.exe", "FlashLock", "FlashLock.exe",
    *SOURCE_MODULES, "flashlock.py", "frontend.py", "backend.py",
    "README.md", "requirements.txt",
    "FlashLock.app",
}
PROTECTED_PROJECT_DIRS = {
    ".git", ".github", ".venv", "build", "config", "dist", "docs", "htmlcov",
    "tests", "venv",
}


class FlashLockError(Exception):
    """An operation failed with a message suitable for CLI or GUI users."""


def app_dir():
    """Return the directory used for FlashLock data and encrypted files.

    Returns:
        Absolute path to the application directory.
    """
    selected_directory = _working_directory.get()
    if selected_directory is not None:
        return selected_directory
    if getattr(sys, "frozen", False):
        if sys.platform == "darwin":
            bundle = os.path.abspath(os.path.join(
                sys.executable, "..", "..", ".."))
            return os.path.dirname(bundle)
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def _is_protected_directory(path):
    """Identify a project support folder or the bundled Windows runtime.

    Args:
        path: Directory to check.

    Returns:
        True if the directory contains protected application or project files.
    """
    if path.name == "_internal" and getattr(sys, "frozen", False):
        return path.resolve() == Path(__file__).resolve().parent
    if path.name not in PROTECTED_PROJECT_DIRS:
        return False
    parent = path.parent.resolve()
    return (parent == Path(__file__).resolve().parent
            or all((parent / module).is_file() for module in SOURCE_MODULES))


def resolve_working_directory(directory):
    """Resolve a user-supplied path to an existing directory.

    Args:
        directory: Absolute, relative, or tilde-prefixed directory path.

    Returns:
        Absolute path to the selected directory.

    Raises:
        OSError: If the directory is missing, inaccessible or reserved by
            the project.
        RuntimeError: If the home directory cannot be resolved.
    """
    path = Path(directory).expanduser().resolve(strict=True)
    if not stat.S_ISDIR(path.stat().st_mode):
        raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR),
                                 str(path))
    if any(_is_protected_directory(p) for p in (path, *path.parents)):
        raise PermissionError(f"Protected FlashLock project directory: {path}")
    return str(path)


@contextmanager
def use_working_directory(directory):
    """Set the working directory for one CLI invocation.

    Args:
        directory: Path to an existing directory, or None for the default.

    Yields:
        The active directory for backend operations.
    """
    if directory is None:
        yield app_dir()
        return
    resolved = resolve_working_directory(directory)
    token = _working_directory.set(resolved)
    try:
        yield resolved
    finally:
        _working_directory.reset(token)


def get_salt(folder):
    """Read the key-derivation salt or create it on first use.

    Args:
        folder: Directory containing the salt file.

    Returns:
        Existing or newly generated 16-byte salt.

    Raises:
        OSError: If the salt file cannot be read or created.
    """
    salt_path = os.path.join(folder, SALT_FILE)
    if os.path.exists(salt_path):
        with open(salt_path, "rb") as file:
            existing_salt = file.read()
        return existing_salt
    new_salt = os.urandom(16)
    with open(salt_path, "wb") as file:
        file.write(new_salt)
    return new_salt


def derive_key(password, salt):
    """Derive a 32-byte encryption key using PBKDF2-HMAC-SHA256.

    Args:
        password: User password as text.
        salt: Salt bytes used for key derivation.

    Returns:
        32-byte derived key.
    """
    password_bytes = password.encode("utf-8")
    derived_key = hashlib.pbkdf2_hmac(
        "sha256", password_bytes, salt, ITERATIONS, dklen=32
    )
    return derived_key


def fernet_key(raw_key):
    """Encode a raw key in the URL-safe Base64 format Fernet requires.

    Args:
        raw_key: Raw 32-byte encryption key.

    Returns:
        URL-safe Base64 encoded key.
    """
    encoded_key = base64.urlsafe_b64encode(raw_key)
    return encoded_key


def make_marker(raw_key):
    """Create the HMAC password-verification marker.

    Args:
        raw_key: Derived encryption key.

    Returns:
        32-byte HMAC-SHA256 digest.
    """
    marker_tag = hmac.new(raw_key, MARKER_MSG, hashlib.sha256).digest()
    return marker_tag


def write_marker(folder, raw_key):
    """Write a password-verification marker into the application directory.

    Args:
        folder: Directory where the marker is written.
        raw_key: Derived encryption key used to create the marker.

    Raises:
        OSError: If the marker cannot be written.
    """
    marker_tag = make_marker(raw_key)
    with open(os.path.join(folder, MARKER_FILE), "wb") as file:
        file.write(marker_tag)


def check_marker(folder, raw_key):
    """Check whether a key matches the stored password marker.

    Args:
        folder: Directory containing the marker.
        raw_key: Candidate derived encryption key.

    Returns:
        True when the marker matches, otherwise False.

    Raises:
        OSError: If an existing marker cannot be read.
    """
    marker_path = os.path.join(folder, MARKER_FILE)
    if not os.path.exists(marker_path):
        return False  # маркера ещё нет — проверять нечего
    with open(marker_path, "rb") as file:
        stored_marker = file.read()
    expected_marker = make_marker(raw_key)
    return hmac.compare_digest(stored_marker, expected_marker)


def has_marker():
    """Return whether FlashLock has a stored password marker.

    Returns:
        True if the marker exists in the application directory.
    """
    return os.path.exists(os.path.join(app_dir(), MARKER_FILE))


def secure_delete(path):
    """Best-effort overwrite and remove a file, or remove a symlink.

    Overwriting cannot guarantee physical erasure on flash storage because
    wear-leveling may retain earlier blocks.

    Args:
        path: File or symbolic link to remove.

    Raises:
        OSError: If the path cannot ultimately be removed.
    """
    if os.path.islink(path):
        os.remove(path)
        return
    try:
        with open(path, "r+b") as file:
            info = os.fstat(file.fileno())
            if info.st_nlink == 1:
                file.write(os.urandom(info.st_size))
    except OSError:
        pass  # если перезаписать не вышло — ниже просто удалим
    os.remove(path)


def make_payload(path):
    """Build the encrypted payload for a file or symbolic link.

    Args:
        path: Source file or symbolic link.

    Returns:
        Dictionary containing file data and metadata, or a symlink target.

    Raises:
        OSError: If the source cannot be inspected or read.
    """
    if os.path.islink(path):
        return {
            "type": "symlink",
            "target": os.readlink(path),
        }
    st = os.lstat(path)
    with open(path, "rb") as file:
        data = file.read()
    return {
        "type": "file",
        "mode": stat.S_IMODE(st.st_mode),  # только биты прав (rwx)
        "mtime": st.st_mtime,
        "atime": st.st_atime,
        "data": base64.b64encode(data).decode("ascii"),
    }


def restore_payload(root, original_name, payload):
    """Restore a file or symbolic link from its decrypted payload.

    Args:
        root: Destination directory.
        original_name: Preferred name. A numbered suffix is used if occupied.
        payload: Decoded file or symlink payload.

    Raises:
        OSError: If the entry cannot be created or its metadata restored.
        KeyError: If required payload fields are missing.
    """
    stem, extension = os.path.splitext(original_name)
    for number in count():
        name = (
            original_name if number == 0 else f"{stem} ({number}){extension}"
        )
        target_path = os.path.join(root, name)
        if os.path.lexists(target_path):
            continue
        try:
            _restore_payload_at_path(root, target_path, payload)
        except FileExistsError:
            continue
        return


def _restore_payload_at_path(root, target_path, payload):
    """Write a restored entry to a specific unoccupied path.

    Args:
        root: Directory used for staging.
        target_path: Full destination path.
        payload: Decoded file or symlink payload.

    Raises:
        OSError: If the entry cannot be created or its metadata restored.
    """
    if payload["type"] == "symlink":
        os.symlink(payload["target"], target_path)
        return
    times = (payload["atime"], payload["mtime"])
    mode = payload["mode"]
    data = base64.b64decode(payload["data"])
    with tempfile.TemporaryDirectory(
            prefix=".flashlock_restore_", dir=root) as staging:
        staged_path = os.path.join(staging, "file")
        with open(staged_path, "wb") as file:
            file.write(data)
        os.utime(staged_path, times)
        if os.name == "nt":
            os.chmod(staged_path, mode)
            # Windows refuses to replace an existing target.
            os.rename(staged_path, target_path)
            return
        os.chmod(staged_path, mode)
        try:
            os.link(staged_path, target_path)
        except OSError as error:
            if error.errno not in {
                    errno.ENOTSUP,
                    errno.EOPNOTSUPP,
                    errno.EPERM,
                    errno.ENOSYS}:
                raise
            # FAT/exFAT cannot publish a file with a hard link.
            destination = open(target_path, "xb")
            try:
                with destination:
                    destination.write(data)
                os.utime(target_path, times)
                os.chmod(target_path, mode)
            except BaseException:
                os.remove(target_path)
                raise


def _windows_hidden_or_system(path):
    """Return whether a Windows path has hidden or system attributes.

    Args:
        path: Filesystem path to inspect.

    Returns:
        True when the path has a hidden or system attribute.
    """
    try:
        attributes = getattr(
            os.stat(path, follow_symlinks=False), "st_file_attributes", 0)
    except (AttributeError, OSError):
        return False
    hidden = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
    system = getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)
    return bool(attributes & (hidden | system))


def is_hidden_entry(path, name, platform=None):
    """Determine whether an entry should be excluded from processing.

    Args:
        path: Full path to the filesystem entry.
        name: Entry name.
        platform: Optional platform identifier, defaulting to the host.

    Returns:
        True for dotfiles or Windows hidden/system entries.
    """
    if name.startswith("."):
        return True
    if platform is None:
        platform = sys.platform
    return platform == "win32" and _windows_hidden_or_system(path)


def visible_directory(path, name):
    """Return whether a directory should be traversed.

    Args:
        path: Full directory path.
        name: Directory name.

    Returns:
        False for hidden entries, application bundles, Python caches,
        and the source project's configuration, tests, docs and build
        directories.
    """
    if name == "__pycache__":
        return False
    if _is_protected_directory(Path(path)):
        return False
    return not is_hidden_entry(path, name) and not name.endswith(".app")


def raise_walk_error(error):
    """Re-raise an error reported by ``os.walk``.

    Args:
        error: Filesystem error reported during directory traversal.

    Raises:
        OSError: Always raises the supplied error.
    """
    raise error


def decode_directory_name(cipher, name):
    """Decrypt and validate a directory name with the FlashLock suffix.

    Args:
        cipher: Fernet cipher for the active key.
        name: Encrypted directory entry name.

    Returns:
        Original directory name, or None for a foreign/invalid token.

    Raises:
        ValueError: If a valid token decodes to an unsafe path component.
    """
    if not name.endswith(DIRECTORY_SUFFIX):
        return None
    try:
        original_name = cipher.decrypt(
            name[:-len(DIRECTORY_SUFFIX)].encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError):
        return None
    if (original_name in ("", ".", "..") or "\0" in original_name
            or os.path.basename(original_name) != original_name
            or os.path.splitdrive(original_name)[0]):
        raise ValueError(f"Invalid encrypted directory name: {name}")
    return original_name


def encrypt_folder(folder, key):
    """Encrypt visible files and directory names below a folder.

    Args:
        folder: Root directory to process.
        key: URL-safe Fernet key.

    Returns:
        Number of encrypted files.

    Raises:
        OSError: If traversal or a filesystem operation fails.
        ValueError: If an encrypted directory name is unsafe.
    """
    folder = resolve_working_directory(folder)
    cipher = Fernet(key)
    count = 0  # сколько файлов зашифровано
    for root, dirs, files in os.walk(folder, onerror=raise_walk_error):
        dirs[:] = [name for name in dirs
                   if visible_directory(os.path.join(root, name), name)]
        for name in dirs[:]:
            path = os.path.join(root, name)
            if os.path.islink(path):
                dirs.remove(name)
                files.append(name)
                continue
            if decode_directory_name(cipher, name) is not None:
                continue
            encrypted_name = cipher.encrypt(
                name.encode("utf-8")).decode("ascii") + DIRECTORY_SUFFIX
            destination = os.path.join(root, encrypted_name)
            if os.path.lexists(destination):
                raise FileExistsError(destination)
            os.rename(path, destination)
            dirs[dirs.index(name)] = encrypted_name
        for name in files:
            if (is_hidden_entry(os.path.join(root, name), name)
                    or name.endswith(".enc") or name in PROTECTED_NAMES):
                continue
            path = os.path.join(root, name)
            _check_unrecognized_file(path, cipher)
            payload = make_payload(path)
            name_bytes = name.encode("utf-8")
            encrypted_name = cipher.encrypt(name_bytes).decode("ascii")
            payload_bytes = json.dumps(payload).encode("utf-8")
            encrypted_data = cipher.encrypt(payload_bytes)
            encrypted_path = os.path.join(root, encrypted_name + ".enc")
            with open(encrypted_path, "xb") as file:
                file.write(encrypted_data)
            secure_delete(path)
            count += 1
    return count


def _check_unrecognized_file(path, cipher):
    """Stop if a file still has a valid token but lost its original name.

    Args:
        path: Candidate file in the working tree.
        cipher: Fernet instance for the verified password.

    Raises:
        FlashLockError: If restoring the encrypted filename is required.
        OSError: If the file cannot be inspected.
    """
    if not stat.S_ISREG(os.lstat(path).st_mode):
        return
    with open(path, "rb") as stream:
        if stream.read(2) != b"gA":
            return
        stream.seek(0)
        try:
            cipher.extract_timestamp(stream.read())
        except InvalidToken:
            return
    raise FlashLockError(
        f"Encrypted file with an unrecognized name: {path}. "
        "Restore its original encrypted name before continuing."
    )


def decrypt_folder(folder, key):
    """Decrypt FlashLock files and restore encrypted directory names.

    Args:
        folder: Root directory to process.
        key: URL-safe Fernet key.

    Returns:
        Number of restored files.

    Raises:
        OSError: If traversal or a filesystem operation fails.
        ValueError: If encrypted data is corrupt or unsupported.
    """
    folder = resolve_working_directory(folder)
    cipher = Fernet(key)
    count = 0  # сколько файлов расшифровано
    for root, dirs, files in os.walk(folder, onerror=raise_walk_error):
        dirs[:] = [name for name in dirs
                   if visible_directory(os.path.join(root, name), name)]
        for index, name in enumerate(dirs):
            path = os.path.join(root, name)
            if os.path.islink(path):
                continue
            original_name = decode_directory_name(cipher, name)
            if original_name is None:
                continue
            destination = os.path.join(root, original_name)
            if os.path.lexists(destination):
                raise FileExistsError(destination)
            os.rename(path, destination)
            dirs[index] = original_name
        for name in files:
            path = os.path.join(root, name)
            if not name.endswith(".enc"):
                _check_unrecognized_file(path, cipher)
                continue
            token = name[:-4]
            try:
                token_bytes = token.encode("ascii")
                original_name = cipher.decrypt(token_bytes).decode("utf-8")
            except (InvalidToken, UnicodeError):
                _check_unrecognized_file(path, cipher)
                continue
            path = os.path.join(root, name)
            with open(path, "rb") as file:
                data = file.read()
            try:
                payload_bytes = cipher.decrypt(data)
            except InvalidToken:
                raise ValueError(f"Wrong password or corrupted file: {name}")
            try:
                payload = json.loads(payload_bytes.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise ValueError(
                    f"Unsupported file format (old version?): {name}")
            restore_payload(root, original_name, payload)
            os.remove(path)
            count += 1
    return count


def encrypt(password):
    """Encrypt files in the application directory with a password.

    Args:
        password: Password used to derive the encryption key.

    Returns:
        Pair of True and a user-facing success message.

    Raises:
        FlashLockError: If password or data validation fails.
        OSError: If a filesystem operation fails.
    """
    folder = app_dir()
    salt = get_salt(folder)
    raw_key = derive_key(password, salt)
    marker_path = os.path.join(folder, MARKER_FILE)
    if os.path.exists(marker_path):
        if not check_marker(folder, raw_key):
            raise FlashLockError("Wrong password.")
    else:
        write_marker(folder, raw_key)
    key = fernet_key(raw_key)
    count = encrypt_folder(folder, key)
    return True, f"Encrypted files: {count}"


def decrypt(password):
    """Decrypt files in the application directory with a password.

    Args:
        password: Password used to derive the decryption key.

    Returns:
        Pair of True and a user-facing success message.

    Raises:
        FlashLockError: If password or data validation fails.
        OSError: If a filesystem operation fails.
    """
    folder = app_dir()
    salt_path = os.path.join(folder, SALT_FILE)
    if not os.path.exists(salt_path):
        raise FlashLockError("Salt file not found.")
    marker_path = os.path.join(folder, MARKER_FILE)
    if not os.path.exists(marker_path):
        raise FlashLockError("Marker file not found. Cannot verify password.")
    salt = get_salt(folder)
    raw_key = derive_key(password, salt)
    if not check_marker(folder, raw_key):
        raise FlashLockError("Wrong password.")
    key = fernet_key(raw_key)
    try:
        count = decrypt_folder(folder, key)
    except (ValueError, KeyError) as error:
        raise FlashLockError(f"Could not decrypt files: {error}") from error
    return True, f"Decrypted files: {count}"


def has_encrypted_files(key=None):
    """Check whether encrypted files or directories are present.

    Args:
        key: Optional Fernet key used to ignore unrelated ``.enc`` files.

    Returns:
        True if encrypted entries are found.

    Raises:
        OSError: If directory traversal fails.
    """
    folder = app_dir()
    if key is not None:
        return _has_files_encrypted_with_key(folder, key)
    for root, dirs, files in os.walk(folder, onerror=raise_walk_error):
        dirs[:] = [name for name in dirs
                   if visible_directory(os.path.join(root, name), name)]
        if any(name.endswith(DIRECTORY_SUFFIX) for name in dirs):
            return True
        for name in files:
            if name.endswith(".enc"):
                return True
    return False


def _has_files_encrypted_with_key(folder, key):
    """Check for encrypted entries created with a specific key.

    Args:
        folder: Directory tree to inspect.
        key: URL-safe Fernet key.

    Returns:
        True if at least one entry decrypts as a FlashLock name.

    Raises:
        OSError: If directory traversal fails.
    """
    cipher = Fernet(key)
    for root, dirs, files in os.walk(folder, onerror=raise_walk_error):
        dirs[:] = [name for name in dirs
                   if visible_directory(os.path.join(root, name), name)]
        for name in dirs:
            if decode_directory_name(cipher, name) is not None:
                return True
        for name in files:
            path = os.path.join(root, name)
            if not name.endswith(".enc"):
                _check_unrecognized_file(path, cipher)
                continue
            token = name[:-4]
            try:
                cipher.decrypt(token.encode("ascii")).decode("utf-8")
            except (InvalidToken, UnicodeError):
                _check_unrecognized_file(path, cipher)
                continue
            return True
    return False


def change_password(current_password, new_password):
    """Change the password marker after all FlashLock data is decrypted.

    Args:
        current_password: Existing password.
        new_password: Replacement password, at least eight characters long.

    Returns:
        Pair of True and a user-facing success message.

    Raises:
        FlashLockError: If password or data validation fails.
        OSError: If a filesystem operation fails.
    """
    folder = app_dir()
    temporary_path = None
    try:
        salt_path = os.path.join(folder, SALT_FILE)
        marker_path = os.path.join(folder, MARKER_FILE)
        if not os.path.exists(salt_path) or not os.path.exists(marker_path):
            raise FlashLockError(
                "No password set yet, or password metadata is "
                "missing.")
        with open(salt_path, "rb") as file:
            salt = file.read()
        old_key = derive_key(current_password, salt)
        if not check_marker(folder, old_key):
            raise FlashLockError("Wrong current password.")
        if len(new_password) < 8:
            raise FlashLockError(
                "Use at least 8 characters for the new password.")
        if current_password == new_password:
            raise FlashLockError(
                "Choose a password different from the current "
                "password.")
        if _has_files_encrypted_with_key(folder, fernet_key(old_key)):
            raise FlashLockError(
                "Decrypt your files first — some files are still "
                "encrypted.")
        new_key = derive_key(new_password, salt)
        with tempfile.NamedTemporaryFile(
                mode="wb", dir=folder, prefix=".flashlock_change_",
                delete=False) as file:
            temporary_path = file.name
            file.write(make_marker(new_key))
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary_path, marker_path)
        temporary_path = None
        return True, "Password changed. Your files remain decrypted."
    finally:
        if temporary_path is not None:
            try:
                os.remove(temporary_path)
            except OSError:
                pass


def reset_password(current_password):
    """Remove password metadata after verifying the current password.

    Args:
        current_password: Password used to verify ownership of the marker.

    Returns:
        Pair of True and a user-facing success message.

    Raises:
        FlashLockError: If password or data validation fails.
        OSError: If a filesystem operation fails.
    """
    folder = app_dir()
    salt_path = os.path.join(folder, SALT_FILE)
    marker_path = os.path.join(folder, MARKER_FILE)
    if not os.path.exists(salt_path) or not os.path.exists(marker_path):
        raise FlashLockError(
            "No password set yet, or password metadata is "
            "missing.")
    with open(salt_path, "rb") as file:
        salt = file.read()
    raw_key = derive_key(current_password, salt)
    if not check_marker(folder, raw_key):
        raise FlashLockError("Wrong current password.")
    if has_encrypted_files(fernet_key(raw_key)):
        raise FlashLockError(
            "Decrypt your files first — some files are still "
            "encrypted.")
    if os.path.exists(marker_path):
        os.remove(marker_path)
    if os.path.exists(salt_path):
        os.remove(salt_path)
    return True, "Password reset."
