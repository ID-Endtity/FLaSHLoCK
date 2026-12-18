import os

import pytest

import flashlock_backend as backend


@pytest.mark.parametrize("operation", ["decrypt", "reset", "change"])
@pytest.mark.parametrize("name", ["renamed.enc", "renamed.bin"])
def test_renamed_data(tmp_path, operation, name):
    with backend.use_working_directory(tmp_path):
        source = tmp_path / "source.txt"
        source.write_bytes(b"example")
        password = "demo-pass"
        backend.encrypt(password)
        encrypted = next(tmp_path.glob("*.enc"))
        renamed = encrypted.rename(tmp_path / name)
        with pytest.raises(backend.FlashLockError, match="unrecognized"):
            if operation == "change":
                backend.change_password(password, "different")
            elif operation == "reset":
                backend.reset_password(password)
            else:
                backend.decrypt(password)
        renamed.rename(encrypted)
        backend.decrypt(password)
        assert source.read_bytes() == b"example"


def test_hard_link(tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    original = tmp_path / "outside"
    original.write_bytes(b"original")
    alias = folder / "inside"
    try:
        os.link(original, alias)
    except OSError as error:
        if getattr(error, "winerror", None) in (1, 5, 50):
            pytest.skip(str(error))
        raise
    with backend.use_working_directory(folder):
        backend.encrypt("demo-pass")
        assert original.read_bytes() == b"original"
        backend.decrypt("demo-pass")
        assert alias.read_bytes() == original.read_bytes()
