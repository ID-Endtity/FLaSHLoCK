"""Tests for flashlock_backend.py.

Run with:  pytest tests/test_backend.py -v
"""

import importlib.util
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

BACKEND_PATH = Path(__file__).resolve().parents[1] / "flashlock_backend.py"


def _load_backend():
    """Provide test setup or a reusable test helper."""
    spec = importlib.util.spec_from_file_location(
        "flashlock_backend", BACKEND_PATH
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


backend = _load_backend()


@pytest.fixture
def d(monkeypatch, tmp_path):
    """A temp directory that the backend treats as its app_dir."""
    folder = str(tmp_path)
    monkeypatch.setattr(backend, "app_dir", lambda: folder)
    return folder


@pytest.fixture
def symlink_available(tmp_path):
    """Require native symbolic-link support, including OS permissions."""
    link = tmp_path / "symlink-probe"
    try:
        os.symlink("missing-target", link)
    except OSError as error:
        unsupported = {
            backend.errno.EPERM,
            backend.errno.EACCES,
            backend.errno.ENOTSUP,
            backend.errno.ENOSYS,
        }
        if error.errno in unsupported or getattr(
            error, "winerror", None
        ) in {1, 50, 1314}:
            pytest.skip(f"Native symbolic links unavailable: {error}")
        raise
    else:
        link.unlink()


@pytest.fixture
def filesystem_mode(tmp_path):
    """Measure the mode this filesystem supports for an ordinary file."""

    def supported_mode(requested):
        probe = tmp_path / "mode-probe"
        probe.write_bytes(b"probe")
        try:
            probe.chmod(requested)
            return stat.S_IMODE(probe.stat().st_mode)
        finally:
            probe.chmod(stat.S_IREAD | stat.S_IWRITE)
            probe.unlink()

    return supported_mode


@pytest.fixture
def posix_publication(monkeypatch):
    """Exercise the POSIX publication branch without changing global os."""
    platform_os = SimpleNamespace(**{**vars(os), "name": "posix"})
    monkeypatch.setattr(backend, "os", platform_os)


def write(path, content):
    """Provide test setup or a reusable test helper."""
    with open(path, "wb") as f:
        f.write(content)


# ---------- crypto helpers ----------


def test_get_salt_creates_and_reuses(d):
    """Verify get salt creates and reuses."""
    salt1 = backend.get_salt(d)
    assert os.path.exists(os.path.join(d, backend.SALT_FILE))
    salt2 = backend.get_salt(d)
    assert salt1 == salt2  # salt must never change once created


def test_derive_key_deterministic():
    """Verify derive key deterministic."""
    salt = b"x" * 16
    assert backend.derive_key("pw", salt) == backend.derive_key("pw", salt)


def test_derive_key_differs_by_password():
    """Verify derive key differs by password."""
    salt = b"x" * 16
    assert backend.derive_key("pw1", salt) != backend.derive_key(
        "pw2", salt
    )


def test_derive_key_differs_by_salt():
    """Verify derive key differs by salt."""
    assert backend.derive_key("pw", b"a" * 16) != backend.derive_key(
        "pw", b"b" * 16
    )


def test_marker_round_trip(d):
    """Verify marker round trip."""
    raw = backend.derive_key("password123", backend.get_salt(d))
    backend.write_marker(d, raw)
    assert backend.check_marker(d, raw) is True
    wrong = backend.derive_key("wrongpass", backend.get_salt(d))
    assert backend.check_marker(d, wrong) is False


# ---------- encrypt / decrypt ----------


def test_round_trip_file(d):
    """Verify round trip file."""
    write(os.path.join(d, "secret.txt"), b"hello world")
    ok, msg = backend.encrypt("password123")
    assert ok and "Encrypted files: 1" in msg
    assert not os.path.exists(os.path.join(d, "secret.txt"))
    ok, msg = backend.decrypt("password123")
    assert ok and "Decrypted files: 1" in msg
    with open(os.path.join(d, "secret.txt"), "rb") as f:
        assert f.read() == b"hello world"


def test_wrong_password_rejected(d):
    """Verify wrong password rejected."""
    write(os.path.join(d, "secret.txt"), b"data")
    backend.encrypt("password123")
    with pytest.raises(backend.FlashLockError, match="Wrong password"):
        backend.encrypt("wrongpass1")
    with pytest.raises(backend.FlashLockError, match="Wrong password"):
        backend.decrypt("wrongpass1")


def test_decrypt_reports_corrupted_payload_and_preserves_input(d):
    root = Path(d)
    original = root / "example.txt"
    original.write_bytes(b"test data")
    assert backend.encrypt("password123")[0]
    ciphertext = next(root.glob("*.enc"))
    ciphertext.write_bytes(b"corrupted test data")

    with pytest.raises(backend.FlashLockError, match="corrupted file"):
        backend.decrypt("password123")

    assert ciphertext.read_bytes() == b"corrupted test data"
    assert not original.exists()


def test_filename_is_hidden(d):
    """Verify filename is hidden."""
    write(os.path.join(d, "secret.txt"), b"data")
    backend.encrypt("password123")
    names = os.listdir(d)
    assert "secret.txt" not in names
    assert any(name.endswith(".enc") for name in names)


def test_nested_and_empty_folders_round_trip(d):
    """Verify nested and empty folders round trip."""
    root = Path(d)
    nested = root / "Документы" / "Archive"
    nested.mkdir(parents=True)
    (nested / "secret.txt").write_bytes(b"nested data")
    (root / "Empty").mkdir()

    assert backend.encrypt("password123")[0]
    assert not (root / "Документы").exists()
    assert not (root / "Empty").exists()
    encrypted_dirs = set(root.rglob("*.dir.enc"))
    assert len(encrypted_dirs) == 3
    assert backend.encrypt("password123")[0]
    assert set(root.rglob("*.dir.enc")) == encrypted_dirs

    assert backend.decrypt("password123")[0]
    assert (nested / "secret.txt").read_bytes() == b"nested data"
    assert (root / "Empty").is_dir()


def test_reset_blocked_while_only_empty_folder_is_encrypted(d):
    """Verify reset blocked while only empty folder is encrypted."""
    (Path(d) / "Empty").mkdir()
    assert backend.encrypt("password123")[0]
    with pytest.raises(
        backend.FlashLockError, match="Decrypt your files first"
    ):
        backend.reset_password("password123")
    assert backend.decrypt("password123")[0]
    assert backend.reset_password("password123")[0]


def test_hidden_files_skipped(d):
    """Verify hidden files skipped."""
    write(os.path.join(d, ".hidden"), b"hidden")
    write(os.path.join(d, "visible.txt"), b"visible")
    os.makedirs(os.path.join(d, ".hiddendir"))
    write(os.path.join(d, ".hiddendir", "x.txt"), b"x")
    ok, msg = backend.encrypt("password123")
    assert "Encrypted files: 1" in msg  # only visible.txt
    assert os.path.exists(os.path.join(d, ".hidden"))
    assert os.path.exists(os.path.join(d, ".hiddendir", "x.txt"))


def test_windows_hidden_and_system_entries_skipped(d, monkeypatch):
    """Verify windows hidden and system entries skipped."""
    hidden_file = os.path.join(d, "windows-hidden.txt")
    system_file = os.path.join(d, "windows-system.txt")
    hidden_dir = os.path.join(d, "windows-hidden-dir")
    write(hidden_file, b"hidden")
    write(system_file, b"system")
    os.makedirs(hidden_dir)
    write(os.path.join(hidden_dir, "nested.txt"), b"nested")
    write(os.path.join(d, "visible.txt"), b"visible")

    hidden_paths = {hidden_file, system_file, hidden_dir}
    monkeypatch.setattr(
        backend,
        "_windows_hidden_or_system",
        lambda path: path in hidden_paths,
    )

    assert backend.is_hidden_entry(
        hidden_file, "windows-hidden.txt", platform="win32"
    )
    assert backend.is_hidden_entry(
        system_file, "windows-system.txt", platform="win32"
    )
    monkeypatch.setattr(
        backend,
        "is_hidden_entry",
        lambda path, name: name.startswith(".") or path in hidden_paths,
    )
    assert (
        backend.visible_directory(hidden_dir, "windows-hidden-dir") is False
    )
    assert (
        backend.encrypt_folder(
            d,
            backend.fernet_key(
                backend.derive_key("password123", backend.get_salt(d))
            ),
        )
        == 1
    )
    assert os.path.exists(hidden_file)
    assert os.path.exists(system_file)
    assert os.path.exists(os.path.join(hidden_dir, "nested.txt"))
    assert not os.path.exists(os.path.join(d, "visible.txt"))


def test_foreign_enc_skipped(d):
    """Verify foreign enc skipped."""
    write(
        os.path.join(d, "big5.enc"), b"plaintext tcl encoding"
    )  # a foreign .enc file
    write(os.path.join(d, "real.txt"), b"real data")
    backend.encrypt("password123")
    backend.decrypt("password123")
    assert os.path.exists(
        os.path.join(d, "big5.enc")
    )  # untouched, no crash
    with open(os.path.join(d, "real.txt"), "rb") as f:
        assert f.read() == b"real data"


# ---------- metadata preservation ----------


def test_symlink_preserved(d, symlink_available):
    """Verify symlink preserved."""
    write(os.path.join(d, "target.txt"), b"target content")
    os.symlink("target.txt", os.path.join(d, "link"))
    backend.encrypt("password123")
    backend.decrypt("password123")
    assert os.path.islink(os.path.join(d, "link"))
    assert os.readlink(os.path.join(d, "link")) == "target.txt"


def test_permissions_preserved(d):
    """Verify permissions preserved."""
    p = os.path.join(d, "run.sh")
    write(p, b"#!/bin/sh\necho hi\n")
    os.chmod(p, 0o755)
    expected_mode = stat.S_IMODE(os.stat(p).st_mode)
    backend.encrypt("password123")
    backend.decrypt("password123")
    assert stat.S_IMODE(os.stat(p).st_mode) == expected_mode


def test_mtime_preserved(d):
    """Verify mtime preserved."""
    p = os.path.join(d, "f.txt")
    write(p, b"data")
    os.utime(p, (1000000.0, 2000000.0))
    backend.encrypt("password123")
    backend.decrypt("password123")
    assert abs(os.stat(p).st_mtime - 2000000.0) < 0.01


# ---------- reset ----------


def test_reset_blocked_while_encrypted(d):
    """Verify reset blocked while encrypted."""
    write(os.path.join(d, "secret.txt"), b"data")
    backend.encrypt("password123")
    with pytest.raises(
        backend.FlashLockError, match="Decrypt your files first"
    ):
        backend.reset_password("password123")
    assert backend.has_marker()


def test_reset_after_decrypt(d):
    """Verify reset after decrypt."""
    write(os.path.join(d, "secret.txt"), b"data")
    backend.encrypt("password123")
    backend.decrypt("password123")
    ok, msg = backend.reset_password("password123")
    assert ok is True and "Password reset" in msg
    assert backend.has_marker() is False
    assert not os.path.exists(os.path.join(d, backend.SALT_FILE))
    assert not os.path.exists(os.path.join(d, backend.MARKER_FILE))


def test_has_marker(d):
    """Verify has marker."""
    assert backend.has_marker() is False
    write(os.path.join(d, "x.txt"), b"data")
    backend.encrypt("password123")
    assert backend.has_marker() is True


def test_has_encrypted_files(d):
    """Verify has encrypted files."""
    assert backend.has_encrypted_files() is False
    write(os.path.join(d, "x.txt"), b"data")
    backend.encrypt("password123")
    assert backend.has_encrypted_files() is True


# ---------- helpers and failure handling ----------


def test_app_dir_points_to_module_directory(monkeypatch):
    """Verify app dir points to module directory."""
    monkeypatch.setattr(backend.sys, "frozen", False, raising=False)
    assert backend.app_dir() == os.path.dirname(
        os.path.abspath(BACKEND_PATH)
    )


def test_app_dir_frozen_windows(monkeypatch, tmp_path):
    """Verify app dir frozen windows."""
    executable = tmp_path / "FlashLock.exe"
    monkeypatch.setattr(backend.sys, "frozen", True, raising=False)
    monkeypatch.setattr(backend.sys, "platform", "win32")
    monkeypatch.setattr(backend.sys, "executable", str(executable))
    assert backend.app_dir() == str(tmp_path)


def test_app_dir_frozen_macos(monkeypatch, tmp_path):
    """Verify app dir frozen macos."""
    executable = (
        tmp_path / "FlashLock.app" / "Contents" / "MacOS" / "FlashLock"
    )
    executable.parent.mkdir(parents=True)
    monkeypatch.setattr(backend.sys, "frozen", True, raising=False)
    monkeypatch.setattr(backend.sys, "platform", "darwin")
    monkeypatch.setattr(backend.sys, "executable", str(executable))
    assert backend.app_dir() == str(tmp_path)


def test_get_salt_reads_existing_bytes(d):
    """Verify get salt reads existing bytes."""
    expected = b"existing salt"
    write(os.path.join(d, backend.SALT_FILE), expected)
    assert backend.get_salt(d) == expected


def test_crypto_helpers_have_expected_format():
    """Verify crypto helpers have expected format."""
    raw = bytes(range(32))
    assert backend.fernet_key(raw) == backend.base64.urlsafe_b64encode(raw)
    assert len(backend.make_marker(raw)) == 32


def test_check_marker_without_marker_is_false(d):
    """Verify check marker without marker is false."""
    assert not backend.check_marker(d, b"x" * 32)


def test_write_marker_replaces_marker_contents(d):
    """Verify write marker replaces marker contents."""
    first, second = b"a" * 32, b"b" * 32
    backend.write_marker(d, first)
    backend.write_marker(d, second)
    assert Path(d, backend.MARKER_FILE).read_bytes() == backend.make_marker(
        second
    )


def test_secure_delete_removes_file(d):
    """Verify secure delete removes file."""
    path = os.path.join(d, "secret")
    write(path, b"secret data")
    backend.secure_delete(path)
    assert not os.path.exists(path)


def test_secure_delete_removes_symlink_without_touching_target(
    d, symlink_available
):
    """Verify secure delete removes symlink without touching target."""
    target = os.path.join(d, "target")
    link = os.path.join(d, "link")
    write(target, b"keep")
    os.symlink(target, link)
    backend.secure_delete(link)
    assert not os.path.lexists(link)
    assert Path(target).read_bytes() == b"keep"


def test_make_payload_captures_regular_file_metadata(d):
    """Verify make payload captures regular file metadata."""
    path = Path(d, "example")
    path.write_bytes(b"payload")
    path.chmod(0o640)
    expected_mode = stat.S_IMODE(path.stat().st_mode)
    os.utime(path, (123456.0, 234567.0))
    payload = backend.make_payload(str(path))
    assert payload["type"] == "file"
    assert backend.base64.b64decode(payload["data"]) == b"payload"
    assert payload["mode"] == expected_mode
    assert payload["mtime"] == pytest.approx(234567.0)
    assert payload["atime"] == pytest.approx(123456.0)


def test_make_payload_captures_symlink_target(d, symlink_available):
    """Verify make payload captures symlink target."""
    os.symlink("missing-target", os.path.join(d, "link"))
    assert backend.make_payload(os.path.join(d, "link")) == {
        "type": "symlink",
        "target": "missing-target",
    }


def test_restore_payload_regular_file(d, filesystem_mode):
    """Verify restore payload regular file."""
    backend.restore_payload(
        d,
        "restored",
        {
            "type": "file",
            "data": backend.base64.b64encode(b"restored").decode(),
            "mode": 0o640,
            "atime": 123456.0,
            "mtime": 234567.0,
        },
    )
    path = Path(d, "restored")
    assert path.read_bytes() == b"restored"
    assert stat.S_IMODE(path.stat().st_mode) == filesystem_mode(0o640)
    assert path.stat().st_mtime == pytest.approx(234567.0)
    assert not list(Path(d).glob(".flashlock_restore_*"))


def test_decrypt_uses_next_available_filename(d):
    root = Path(d)
    original = root / "test_sample.py"
    original.write_bytes(b"encrypted source")
    assert backend.encrypt("password123")[0]
    original.write_bytes(b"current source")
    numbered = root / "test_sample (1).py"
    numbered.write_bytes(b"previous copy")

    success, message = backend.decrypt("password123")

    assert success, message
    assert original.read_bytes() == b"current source"
    assert numbered.read_bytes() == b"previous copy"
    assert (root / "test_sample (2).py").read_bytes() == b"encrypted source"
    assert not list(root.glob("*.enc"))


def test_restore_payload_symlink(d, symlink_available):
    """Verify restore payload symlink."""
    backend.restore_payload(
        d, "link", {"type": "symlink", "target": "target"}
    )
    assert os.path.islink(os.path.join(d, "link"))
    assert os.readlink(os.path.join(d, "link")) == "target"


@pytest.mark.parametrize(
    "platform, name, expected",
    [
        ("linux", ".hidden", True),
        ("darwin", "visible", False),
        ("win32", "visible", False),
    ],
)
def test_is_hidden_entry_dot_names(platform, name, expected):
    """Verify is hidden entry dot names."""
    assert (
        backend.is_hidden_entry("unused", name, platform=platform)
        is expected
    )


def test_is_hidden_entry_uses_windows_attributes(monkeypatch):
    """Verify is hidden entry uses windows attributes."""
    monkeypatch.setattr(
        backend, "_windows_hidden_or_system", lambda _path: True
    )
    assert backend.is_hidden_entry("somewhere", "visible", platform="win32")
    assert not backend.is_hidden_entry(
        "somewhere", "visible", platform="linux"
    )


def test_visible_directory_excludes_app_bundles():
    """Verify visible directory excludes app bundles."""
    assert not backend.visible_directory("Example.app", "Example.app")
    assert backend.visible_directory("Documents", "Documents")


def test_encrypt_keeps_project_files_and_encrypts_sample_data(
    d, monkeypatch
):
    root = Path(d)
    monkeypatch.setattr(
        backend, "__file__", str(root / "flashlock_backend.py")
    )
    protected = (
        "flashlock_backend.py",
        "requirements.txt",
        "tests/test_frontend.py",
        "config/build.sh",
        "config/windows_round_trip.py",
        "docs/index.html",
        ".github/workflows/check.yml",
        "dist/FlashLock.zip",
        "__pycache__/flashlock_backend.pyc",
    )
    for name in protected:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("project file", encoding="utf-8")
    sample = root / "test_sample.txt"
    sample.write_text("sample text", encoding="utf-8")
    python_source = b"from math import sqrt\nprint(sqrt(16))\n"
    python_sample = root / "test_sample.py"
    python_sample.write_bytes(python_source)
    user_dirs = [
        root / "personal" / name for name in ("config", "docs", "tests")
    ]
    for folder in user_dirs:
        folder.mkdir(parents=True)
        (folder / "notes.txt").write_bytes(b"private notes")

    assert backend.encrypt("password123")[0]
    assert all(
        (root / name).read_text(encoding="utf-8") == "project file"
        for name in protected
    )
    assert not sample.exists()
    assert not python_sample.exists()
    assert len(list(root.rglob("*.dir.enc"))) == len(user_dirs) + 1
    assert backend.decrypt("password123")[0]
    assert sample.read_text(encoding="utf-8") == "sample text"
    assert python_sample.read_bytes() == python_source
    for folder in user_dirs:
        assert (folder / "notes.txt").read_bytes() == b"private notes"


def test_working_directory_refuses_project_configuration(
    tmp_path, monkeypatch
):
    source = tmp_path / "source"
    config = source / "config" / "nested"
    config.mkdir(parents=True)
    monkeypatch.setattr(
        backend, "__file__", str(source / "flashlock_backend.py")
    )
    with pytest.raises(
        PermissionError, match="Protected FlashLock project directory"
    ):
        with backend.use_working_directory(config):
            pytest.fail("A protected folder was selected")
    user_config = tmp_path / "config"
    user_config.mkdir()
    with backend.use_working_directory(user_config):
        assert backend.app_dir() == str(user_config.resolve())


def test_packaged_app_protects_runtime_and_checkout(tmp_path, monkeypatch):
    runtime = tmp_path / "install" / "_internal"
    runtime.mkdir(parents=True)
    monkeypatch.setattr(backend.sys, "frozen", True, raising=False)
    monkeypatch.setattr(
        backend, "__file__", str(runtime / "flashlock_backend.py")
    )
    assert not backend.visible_directory(runtime, runtime.name)
    with pytest.raises(PermissionError):
        backend.resolve_working_directory(runtime)

    checkout = tmp_path / "checkout"
    config = checkout / "config"
    config.mkdir(parents=True)
    for module in backend.SOURCE_MODULES:
        (checkout / module).touch()
    assert not backend.visible_directory(config, config.name)
    with pytest.raises(PermissionError):
        backend.resolve_working_directory(config)
    assert backend.visible_directory(tmp_path / "_internal", "_internal")


def test_raise_walk_error_raises_original_error():
    """Verify raise walk error raises original error."""
    error = PermissionError("denied")
    with pytest.raises(PermissionError, match="denied"):
        backend.raise_walk_error(error)


def test_decode_directory_name_handles_foreign_and_invalid_names():
    """Verify decode directory name handles foreign and invalid names."""
    cipher = backend.Fernet(backend.fernet_key(b"k" * 32))
    assert backend.decode_directory_name(cipher, "foreign.dir.enc") is None
    encrypted = (
        cipher.encrypt(b"../escape").decode() + backend.DIRECTORY_SUFFIX
    )
    with pytest.raises(
        ValueError, match="Invalid encrypted directory name"
    ):
        backend.decode_directory_name(cipher, encrypted)


def test_has_encrypted_files_with_key_ignores_foreign_enc(d):
    """Verify has encrypted files with key ignores foreign enc."""
    write(os.path.join(d, "foreign.enc"), b"not encrypted by FlashLock")
    assert not backend.has_encrypted_files(backend.fernet_key(b"k" * 32))


@pytest.mark.parametrize(
    "operation", [backend.encrypt_folder, backend.decrypt_folder]
)
def test_folder_operations_propagate_walk_errors(d, monkeypatch, operation):
    """Verify folder operations propagate walk errors."""

    def broken_walk(*_args, **_kwargs):
        """Provide test setup or a reusable test helper."""
        raise PermissionError("scan denied")
        yield

    monkeypatch.setattr(backend.os, "walk", broken_walk)
    with pytest.raises(PermissionError, match="scan denied"):
        operation(d, backend.fernet_key(b"k" * 32))


def test_encrypt_decrypt_report_errors(d, monkeypatch):
    """Verify encrypt decrypt report errors."""

    def broken_walk(*_args, **_kwargs):
        """Provide test setup or a reusable test helper."""
        raise PermissionError("scan denied")
        yield

    monkeypatch.setattr(backend.os, "walk", broken_walk)
    with pytest.raises(PermissionError, match="scan denied"):
        backend.encrypt("password123")
    # Metadata from encrypt is valid, so decrypt reaches the same scan.
    with pytest.raises(PermissionError, match="scan denied"):
        backend.decrypt("password123")


def test_restore_payload_fallback_is_retryable(
    d, monkeypatch, posix_publication
):
    """Verify restore payload fallback is retryable."""
    original_link = backend.os.link
    calls = 0

    def link_once_fails(source, destination):
        """Provide test setup or a reusable test helper."""
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError(backend.errno.EPERM, "hard links unavailable")
        return original_link(source, destination)

    monkeypatch.setattr(backend.os, "link", link_once_fails)
    payload = {
        "type": "file",
        "data": backend.base64.b64encode(b"retry").decode(),
        "mode": 0o600,
        "atime": 1000000.0,
        "mtime": 2000000.0,
    }
    backend.restore_payload(d, "retry.txt", payload)
    assert Path(d, "retry.txt").read_bytes() == b"retry"
    assert calls == 1


def test_restore_payload_cleans_partial_fallback_file(
    d, monkeypatch, posix_publication
):
    """Verify restore payload cleans partial fallback file."""

    def no_links(*_args):
        """Provide test setup or a reusable test helper."""
        raise OSError(backend.errno.EPERM, "hard links unavailable")

    monkeypatch.setattr(backend.os, "link", no_links)
    real_open = open

    def failing_open(path, mode="r", *args, **kwargs):
        """Provide test setup or a reusable test helper."""
        if path == os.path.join(d, "broken.txt") and mode == "xb":

            class BrokenFile:
                """Simulate a failed write to the restore destination."""

                def __enter__(self):
                    """Return the file-like test double."""
                    return self

                def __exit__(self, *_):
                    """Allow the simulated write error to propagate."""
                    return False

                def write(self, _data):
                    """Raise the simulated filesystem error."""
                    raise OSError("write failed")

            Path(path).touch()
            return BrokenFile()
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", failing_open)
    payload = {
        "type": "file",
        "data": backend.base64.b64encode(b"data").decode(),
        "mode": 0o600,
        "atime": 1.0,
        "mtime": 1.0,
    }
    with pytest.raises(OSError, match="write failed"):
        backend.restore_payload(d, "broken.txt", payload)
    assert not os.path.lexists(os.path.join(d, "broken.txt"))
    assert not list(Path(d).glob(".flashlock_restore_*"))


def test_reset_rejects_wrong_password_and_preserves_metadata(d):
    """Verify reset rejects wrong password and preserves metadata."""
    assert backend.encrypt("password123")[0]
    before = {
        name: Path(d, name).read_bytes()
        for name in (backend.SALT_FILE, backend.MARKER_FILE)
    }
    with pytest.raises(
        backend.FlashLockError, match="Wrong current password"
    ):
        backend.reset_password("wrong-password")
    assert {name: Path(d, name).read_bytes() for name in before} == before


def test_working_directory_restored_after_exception(tmp_path):
    default = backend.app_dir()
    nested = tmp_path / "nested"
    nested.mkdir()
    with backend.use_working_directory(tmp_path):
        with pytest.raises(OSError, match="interrupted"):
            with backend.use_working_directory(nested):
                assert backend.app_dir() == str(nested.resolve())
                raise OSError("interrupted")
        assert backend.app_dir() == str(tmp_path.resolve())
    assert backend.app_dir() == default


def test_get_salt_reports_missing_parent(tmp_path):
    with pytest.raises(FileNotFoundError):
        backend.get_salt(tmp_path / "missing")


def test_write_marker_reports_missing_parent(tmp_path):
    with pytest.raises(FileNotFoundError):
        backend.write_marker(tmp_path / "missing", b"k" * 32)


def test_secure_delete_reports_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        backend.secure_delete(tmp_path / "missing")


def test_make_payload_reports_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        backend.make_payload(tmp_path / "missing")


@pytest.mark.parametrize(
    "attributes, expected",
    [
        (0, False),
        (0x2, True),
        (0x4, True),
    ],
)
def test_windows_attribute_filter(monkeypatch, attributes, expected):
    def fake_stat(path, *, follow_symlinks):
        assert path == "entry" and follow_symlinks is False
        return SimpleNamespace(st_file_attributes=attributes)

    with monkeypatch.context() as patch:
        patch.setattr(backend.os, "stat", fake_stat)
        result = backend._windows_hidden_or_system("entry")
    assert result is expected
