"""Tests for the FlashLock command-line interface."""

import argparse
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

import flashlock_cli as cli


@pytest.mark.parametrize("error", [EOFError, KeyboardInterrupt])
def test_password_cancelled(monkeypatch, capsys, error):
    monkeypatch.setattr(cli.getpass, "getpass", Mock(side_effect=error))
    with pytest.raises(SystemExit) as result:
        cli.password("Password: ")
    assert result.value.code == 130
    assert "Cancelled." in capsys.readouterr().err


def test_password_returns_input(monkeypatch):
    getpass = Mock(return_value="test-password")
    monkeypatch.setattr(cli.getpass, "getpass", getpass)
    assert cli.password("Password: ") == "test-password"
    getpass.assert_called_once_with("Password: ")


def test_open_frontend_runs_mainloop(monkeypatch):
    root, app = Mock(), Mock()
    tk = Mock(return_value=root)
    monkeypatch.setitem(sys.modules, "tkinter", SimpleNamespace(Tk=tk))
    monkeypatch.setitem(
        sys.modules, "flashlock_frontend", SimpleNamespace(App=app)
    )
    assert cli.open_frontend() == 0
    tk.assert_called_once_with()
    app.assert_called_once_with(root)
    root.mainloop.assert_called_once_with()


@pytest.mark.parametrize("cancel", [True, False])
def test_finder_launch_uses_selected_folder(monkeypatch, tmp_path, cancel):
    root = Mock()
    dialog = Mock()
    dialog.askdirectory.return_value = "" if cancel else str(tmp_path)
    app = Mock()
    tk = SimpleNamespace(Tk=lambda: root, filedialog=dialog)
    monkeypatch.setitem(sys.modules, "tkinter", tk)
    monkeypatch.setitem(
        sys.modules, "flashlock_frontend", SimpleNamespace(App=app)
    )
    default = cli.backend.app_dir()
    active = []
    root.mainloop.side_effect = lambda: active.append(cli.backend.app_dir())

    assert cli.open_frontend(choose_directory=True) == 0
    assert cli.backend.app_dir() == default
    if cancel:
        root.destroy.assert_called_once_with()
        app.assert_not_called()
        assert active == []
    else:
        app.assert_called_once_with(root)
        assert active == [str(tmp_path.resolve())]


def test_open_frontend_reports_import_error(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "tkinter", None)
    assert cli.open_frontend() == 1
    assert (
        "Could not open the graphical interface" in capsys.readouterr().err
    )


def test_open_frontend_reports_window_startup_error(monkeypatch, capsys):
    tk = Mock(side_effect=RuntimeError("display unavailable"))
    app = Mock()
    monkeypatch.setitem(sys.modules, "tkinter", SimpleNamespace(Tk=tk))
    monkeypatch.setitem(
        sys.modules, "flashlock_frontend", SimpleNamespace(App=app)
    )
    assert cli.open_frontend() == 1
    app.assert_not_called()
    assert (
        "Could not run the graphical interface: display unavailable"
        in capsys.readouterr().err
    )


def test_interactive_menu_routes_commands(monkeypatch, capsys):
    run = Mock(side_effect=[1, 0, 0, 0, 0])
    monkeypatch.setattr(cli, "run", run)
    monkeypatch.setattr(
        "builtins.input",
        Mock(side_effect=["?", "1", "2", "3", "4", "6", "0"]),
    )
    assert cli.interactive_menu() == 0
    assert run.call_args_list == [
        call(argparse.Namespace(command=command, yes=False))
        for command in (
            "encrypt",
            "decrypt",
            "change-password",
            "reset-password",
            "status",
        )
    ]
    output = capsys.readouterr().out
    assert "Unknown option" in output
    assert "Operation failed." in output


def test_interactive_menu_opens_frontend(monkeypatch):
    frontend = Mock(return_value=1)
    monkeypatch.setattr(cli, "open_frontend", frontend)
    monkeypatch.setattr("builtins.input", Mock(return_value="5"))
    assert cli.interactive_menu() == 1
    frontend.assert_called_once_with()


@pytest.mark.parametrize("error", [EOFError, KeyboardInterrupt])
def test_interactive_menu_exits_on_interrupt(monkeypatch, error):
    monkeypatch.setattr("builtins.input", Mock(side_effect=error))
    assert cli.interactive_menu() == 0


@pytest.fixture
def backend(monkeypatch):
    backend = Mock()
    backend.app_dir.return_value = "/test/flashlock"
    monkeypatch.setattr(cli, "backend", backend)
    return backend


@pytest.mark.parametrize(
    "command, action, marker, answers, yes, expected_args",
    [
        (
            "encrypt",
            "encrypt",
            False,
            ["test-password", "test-password"],
            False,
            ("test-password",),
        ),
        (
            "encrypt",
            "encrypt",
            True,
            ["test-password"],
            False,
            ("test-password",),
        ),
        (
            "decrypt",
            "decrypt",
            True,
            ["test-password"],
            False,
            ("test-password",),
        ),
        (
            "change-password",
            "change_password",
            True,
            ["old-password", "new-password", "new-password"],
            False,
            ("old-password", "new-password"),
        ),
        (
            "reset-password",
            "reset_password",
            True,
            ["test-password"],
            False,
            ("test-password",),
        ),
        (
            "reset-password",
            "reset_password",
            True,
            ["test-password"],
            True,
            ("test-password",),
        ),
    ],
)
@pytest.mark.parametrize("ok", [True, False])
def test_run_calls_backend(
    monkeypatch,
    capsys,
    backend,
    command,
    action,
    marker,
    answers,
    yes,
    expected_args,
    ok,
):
    backend.has_marker.return_value = marker
    operation = getattr(backend, action)
    if ok:
        operation.return_value = (True, "Backend result")
    else:
        operation.side_effect = cli.FlashLockError("Backend result")
    prompt = Mock(side_effect=answers)
    confirmation = Mock(return_value=" YES ")
    monkeypatch.setattr(cli, "password", prompt)
    monkeypatch.setattr("builtins.input", confirmation)

    assert cli.run(argparse.Namespace(command=command, yes=yes)) == int(
        not ok
    )
    operation.assert_called_once_with(*expected_args)
    assert prompt.call_count == len(answers)
    assert confirmation.call_count == int(
        command == "reset-password" and not yes
    )
    captured = capsys.readouterr()
    assert (captured.out if ok else captured.err) == "Backend result\n"


@pytest.mark.parametrize(
    "command, action, answers, message",
    [
        ("encrypt", "encrypt", ["short"], "Use at least 8 characters"),
        (
            "encrypt",
            "encrypt",
            ["test-password", "different"],
            "Passwords don't match",
        ),
        (
            "change-password",
            "change_password",
            ["old-password", "new-password", "different"],
            "New passwords don't match",
        ),
        ("reset-password", "reset_password", [], "No password set yet"),
    ],
)
def test_run_rejects_invalid_input(
    monkeypatch, capsys, backend, command, action, answers, message
):
    backend.has_marker.return_value = False
    monkeypatch.setattr(cli, "password", Mock(side_effect=answers))
    assert cli.run(argparse.Namespace(command=command, yes=False)) == 1
    getattr(backend, action).assert_not_called()
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("reply", ["n", "", "  "])
def test_run_reset_cancelled(monkeypatch, capsys, backend, reply):
    backend.has_marker.return_value = True
    monkeypatch.setattr(cli, "password", Mock(return_value="test-password"))
    monkeypatch.setattr("builtins.input", Mock(return_value=reply))
    assert (
        cli.run(argparse.Namespace(command="reset-password", yes=False))
        == 0
    )
    backend.reset_password.assert_not_called()
    assert "Cancelled." in capsys.readouterr().out


@pytest.mark.parametrize("error", [EOFError, KeyboardInterrupt])
def test_reset_confirmation_interrupt_is_reported(
    monkeypatch,
    capsys,
    backend,
    error,
):
    backend.has_marker.return_value = True
    monkeypatch.setattr(cli, "password", Mock(return_value="test-password"))
    monkeypatch.setattr("builtins.input", Mock(side_effect=error))
    assert (
        cli.run(argparse.Namespace(command="reset-password", yes=False))
        == 1
    )
    backend.reset_password.assert_not_called()
    assert "Cancelled." in capsys.readouterr().err


@pytest.mark.parametrize("present", [True, False])
def test_run_status(capsys, backend, present):
    backend.has_marker.return_value = present
    backend.has_encrypted_files.return_value = present
    assert cli.run(argparse.Namespace(command="status")) == 0
    value = "yes" if present else "no"
    assert capsys.readouterr().out.splitlines() == [
        "Directory: /test/flashlock",
        f"Password set: {value}",
        f"Encrypted files present: {value}",
    ]


def test_run_status_reports_scan_error(capsys, backend):
    backend.has_encrypted_files.side_effect = PermissionError(
        "blocked folder"
    )
    assert cli.run(argparse.Namespace(command="status")) == 1
    assert (
        "Could not check encrypted files: blocked folder"
        in capsys.readouterr().err
    )


def test_run_reports_backend_filesystem_error(monkeypatch, capsys, backend):
    monkeypatch.setattr(cli, "password", Mock(return_value="test-password"))
    backend.decrypt.side_effect = PermissionError("access denied")
    assert cli.run(argparse.Namespace(command="decrypt")) == 1
    assert (
        capsys.readouterr().err == "File operation failed: access denied\n"
    )


@pytest.mark.parametrize("arguments", [["-d"], ["status", "--directory"]])
def test_directory_option_requires_value(monkeypatch, capsys, arguments):
    monkeypatch.setattr(sys, "argv", ["flashlock", *arguments])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 2
    assert "expected one argument" in capsys.readouterr().err


@pytest.mark.parametrize(
    "command",
    ["encrypt", "decrypt", "change-password", "status", "reset-password"],
)
def test_main_parses_commands(monkeypatch, command):
    monkeypatch.setattr(sys, "argv", ["flashlock", command])
    run = Mock(return_value=1)
    monkeypatch.setattr(cli, "run", run)
    assert cli.main() == 1
    assert run.call_args.args[0].command == command
    if command == "reset-password":
        assert run.call_args.args[0].yes is False


def test_main_parses_yes_flag(monkeypatch):
    monkeypatch.setattr(
        sys, "argv", ["flashlock", "reset-password", "--yes"]
    )
    run = Mock(return_value=0)
    monkeypatch.setattr(cli, "run", run)
    assert cli.main() == 0
    run.assert_called_once_with(
        argparse.Namespace(command="reset-password", yes=True)
    )


def test_main_without_arguments_opens_menu(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["flashlock"])
    menu = Mock(return_value=0)
    monkeypatch.setattr(cli, "interactive_menu", menu)
    assert cli.main() == 0
    menu.assert_called_once_with()


@pytest.mark.parametrize(
    "argument, exit_code, stream, message",
    [
        ("--help", 0, "out", "usage: flashlock"),
        ("unknown", 2, "err", "invalid choice"),
    ],
)
def test_main_handles_help_and_unknown_command(
    monkeypatch, capsys, argument, exit_code, stream, message
):
    monkeypatch.setattr(sys, "argv", ["flashlock", argument])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == exit_code
    assert message in getattr(capsys.readouterr(), stream)


def test_cli_encrypt_and_decrypt_round_trip(monkeypatch, tmp_path):
    monkeypatch.setattr(cli.backend, "app_dir", lambda: str(tmp_path))
    monkeypatch.setattr(
        cli.getpass, "getpass", Mock(return_value="test-password")
    )
    path = tmp_path / "example.txt"
    path.write_bytes(b"test data")
    monkeypatch.setattr(sys, "argv", ["flashlock", "encrypt"])
    assert cli.main() == 0
    assert not path.exists()
    assert len(list(tmp_path.glob("*.enc"))) == 1
    monkeypatch.setattr(sys, "argv", ["flashlock", "decrypt"])
    assert cli.main() == 0
    assert path.read_bytes() == b"test data"
    assert not list(tmp_path.glob("*.enc"))


def test_directory_option_keeps_files_and_metadata_in_selected_folder(
    monkeypatch,
    tmp_path,
):
    monkeypatch.chdir(tmp_path)
    default_directory = cli.backend.app_dir()
    selected = tmp_path / "chosen folder"
    selected.mkdir()
    source = selected / "example.txt"
    source.write_bytes(b"selected folder data")
    monkeypatch.setattr(
        cli.getpass, "getpass", Mock(return_value="test-password")
    )

    for command in ("encrypt", "decrypt", "reset-password"):
        argv = ["flashlock", "--directory", selected.name, command]
        if command == "reset-password":
            argv.append("--yes")
        monkeypatch.setattr(sys, "argv", argv)
        assert cli.main() == 0
        assert cli.backend.app_dir() == default_directory

    assert source.read_bytes() == b"selected folder data"
    assert not list(selected.glob("*.enc"))
    assert not (selected / cli.backend.MARKER_FILE).exists()
    assert not (tmp_path / cli.backend.MARKER_FILE).exists()


@pytest.mark.parametrize("exists_as_file", [True, False])
def test_directory_option_rejects_unusable_path(
    monkeypatch,
    tmp_path,
    capsys,
    exists_as_file,
):
    path = tmp_path / "invalid"
    if exists_as_file:
        path.touch()
    monkeypatch.setattr(
        sys, "argv", ["flashlock", "-d", str(path), "status"]
    )
    assert cli.main() == 1
    assert "Could not use working directory:" in capsys.readouterr().err
