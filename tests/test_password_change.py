import os

import pytest

import flashlock_backend as backend


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """Provide test setup or a reusable test helper."""
    monkeypatch.setattr(backend, "app_dir", lambda: str(tmp_path))
    salt = backend.get_salt(str(tmp_path))
    backend.write_marker(
        str(tmp_path), backend.derive_key("old-password", salt)
    )
    return tmp_path


def accepts(folder, password):
    """Provide test setup or a reusable test helper."""
    return backend.check_marker(
        str(folder),
        backend.derive_key(password, backend.get_salt(str(folder))),
    )


def test_change_then_encrypt_and_decrypt(folder):
    """Verify change then encrypt and decrypt."""
    data = folder / "example.txt"
    data.write_bytes(b"local test data")
    salt = (folder / backend.SALT_FILE).read_bytes()
    assert backend.change_password("old-password", "new-password")[0]
    assert accepts(folder, "new-password")
    assert not accepts(folder, "old-password")
    assert (folder / backend.SALT_FILE).read_bytes() == salt
    assert data.read_bytes() == b"local test data"
    with pytest.raises(backend.FlashLockError, match="Wrong password"):
        backend.encrypt("old-password")
    assert backend.encrypt("new-password")[0]
    assert backend.decrypt("new-password")[0]
    assert data.read_bytes() == b"local test data"


@pytest.mark.parametrize(
    "old,new",
    [
        ("wrong-password", "new-password"),
        ("old-password", "short"),
        ("old-password", ""),
        ("old-password", "old-password"),
    ],
)
def test_rejected_change_preserves_metadata(folder, old, new):
    """Verify rejected change preserves metadata."""
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    with pytest.raises(backend.FlashLockError):
        backend.change_password(old, new)
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before
    assert accepts(folder, "old-password")


def test_encrypted_files_block_change(folder):
    """Verify encrypted files block change."""
    (folder / "example.txt").write_bytes(b"test")
    assert backend.encrypt("old-password")[0]
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    with pytest.raises(
        backend.FlashLockError, match="Decrypt your files first"
    ):
        backend.change_password("old-password", "new-password")
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before
    assert backend.decrypt("old-password")[0]


def test_foreign_enc_file_does_not_block_change(folder):
    """Verify foreign enc file does not block change."""
    (folder / "foreign.enc").write_bytes(b"not a FlashLock file")
    ok, message = backend.change_password("old-password", "new-password")
    assert ok, message
    assert accepts(folder, "new-password")
    assert (folder / "foreign.enc").read_bytes() == b"not a FlashLock file"


@pytest.mark.parametrize(
    "missing", [backend.SALT_FILE, backend.MARKER_FILE]
)
def test_missing_metadata_is_not_recreated(folder, missing):
    """Verify missing metadata is not recreated."""
    (folder / missing).unlink()
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    with pytest.raises(backend.FlashLockError, match="metadata is missing"):
        backend.change_password("old-password", "new-password")
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before


def test_replace_failure_preserves_old_password(folder, monkeypatch):
    """Verify replace failure preserves old password."""

    def fail(*args):
        """Provide test setup or a reusable test helper."""
        raise OSError("simulated write failure")

    monkeypatch.setattr(backend.os, "replace", fail)
    with pytest.raises(OSError, match="simulated write failure"):
        backend.change_password("old-password", "new-password")
    assert accepts(folder, "old-password")
    assert not list(folder.glob(".flashlock_change_*"))


def test_reset_still_works_after_change(folder):
    """Verify reset still works after change."""
    assert backend.change_password("old-password", "new-password")[0]
    assert backend.reset_password("new-password")[0]
    assert not backend.has_marker()
    assert not (folder / backend.SALT_FILE).exists()
