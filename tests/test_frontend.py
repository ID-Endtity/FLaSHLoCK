"""Тесты поведения всех функций flashlock_frontend без окон и шифрования.

Запуск: python -m pytest tests/test_frontend.py -v
Tkinter и backend заменяются тестовыми объектами. Пользовательские файлы
не читаются и не изменяются. Вложенные обработчики вызываются через кнопки.
"""

import runpy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import flashlock_frontend as ui


@pytest.fixture
def screen(monkeypatch):
    """Минимальные виджеты сохраняют состояние и реальные callback-функции."""
    widgets = []

    class Variable:
        def __init__(self, master=None, value=0):
            self.value = value

        def get(self):
            return self.value

        def set(self, value):
            self.value = value

    class Widget:
        kind = "Widget"

        def __init__(self, parent=None, **options):
            self.parent = parent
            self.options = options
            self.value = ""
            self.closed = False
            self.bindings = {}
            self.focused = False
            self.mainloop = Mock()
            widgets.append(self)

        def pack(self, **options):
            self.layout = options

        def title(self, text):
            self.caption = text

        def geometry(self, value):
            self.size = value

        def resizable(self, x, y):
            self.resize = (x, y)

        def transient(self, parent):
            self.owner = parent

        def grab_set(self):
            self.modal = True

        def bind(self, event, callback):
            self.bindings[event] = callback

        def focus_set(self):
            self.focused = True

        def get(self):
            variable = self.options.get("textvariable")
            return variable.get() if variable is not None else self.value

        def delete(self, start, end):
            self.value = ""
            variable = self.options.get("textvariable")
            if variable is not None:
                variable.set("")

        def winfo_exists(self):
            return not self.closed

        def lift(self):
            self.raised = True

        def destroy(self):
            self.closed = True

        def config(self, **options):
            self.options.update(options)

        def invoke(self):
            return self.options["command"]()

    for kind in (
        "Tk",
        "Toplevel",
        "Label",
        "Button",
        "Entry",
        "Checkbutton",
    ):
        monkeypatch.setattr(
            ui.tk, kind, type(kind, (Widget,), {"kind": kind})
        )
    # Checkbutton импортирован во frontend и напрямую, и через tk.
    monkeypatch.setattr(ui, "Checkbutton", ui.tk.Checkbutton)
    monkeypatch.setattr(ui.tk, "StringVar", Variable)
    monkeypatch.setattr(ui.tk, "IntVar", Variable)
    for name in ("showinfo", "showerror", "showwarning", "askyesno"):
        monkeypatch.setattr(ui.messagebox, name, Mock(return_value=True))
    dialog = Mock(return_value=SimpleNamespace(result="old-password"))
    monkeypatch.setattr(ui, "ResetDialog", dialog)
    for name, result in {
        "app_dir": "/test/flashlock",
        "has_marker": True,
        "has_encrypted_files": False,
        "encrypt": (True, "Encrypted"),
        "decrypt": (True, "Decrypted"),
        "change_password": (True, "Changed"),
        "reset_password": (True, "Reset"),
    }.items():
        monkeypatch.setattr(
            ui.flashlock_backend, name, Mock(return_value=result)
        )

    root = ui.tk.Tk()
    app = ui.App(root)

    def button(text, parent=None):
        return next(
            w
            for w in reversed(widgets)
            if w.kind == "Button"
            and w.options.get("text") == text
            and (parent is None or w.parent is parent)
        )

    return SimpleNamespace(
        app=app, root=root, widgets=widgets, button=button
    )


def open_change(screen):
    menu = ui.tk.Toplevel(screen.root)
    screen.app.change_pwd(menu)
    window = next(
        w
        for w in reversed(screen.widgets)
        if getattr(w, "caption", "") == "Change Password"
    )
    entries = [
        w
        for w in screen.widgets
        if w.kind == "Entry" and w.parent is window
    ]
    for entry, value in zip(
        entries, ("old-password", "new-password", "new-password")
    ):
        entry.value = value
    return menu, window, entries


def test_init_sets_window_and_working_directory(screen):
    assert screen.app.root is screen.root
    assert screen.app.folder == "/test/flashlock"
    assert screen.root.caption == "Password check"
    assert screen.root.size == "500x300"
    assert screen.root.resize == (False, False)
    assert any(
        "/test/flashlock" in w.options.get("text", "")
        for w in screen.widgets
    )


@pytest.mark.parametrize(
    "label,method,kwargs",
    [
        ("Encrypt", "encr", {}),
        ("Decrypt", "check", {"type": 2}),
        ("Change Password", "password_menu", {}),
    ],
)
def test_main_buttons_route_actions(
    screen, monkeypatch, label, method, kwargs
):
    callback = Mock()
    monkeypatch.setattr(screen.app, method, callback)
    screen.app.menu()
    screen.button(label).invoke()
    callback.assert_called_once_with(**kwargs)


def test_exit_button_closes_root(screen):
    screen.button("Exit").invoke()
    assert screen.root.closed


@pytest.mark.parametrize("has_marker", [True, False])
def test_encr_selects_password_check_or_setup(
    screen, monkeypatch, has_marker
):
    ui.flashlock_backend.has_marker.return_value = has_marker
    monkeypatch.setattr(screen.app, "check", Mock())
    monkeypatch.setattr(screen.app, "set_pwd", Mock())
    screen.app.encr()
    if has_marker:
        screen.app.check.assert_called_once_with(type=1)
        screen.app.set_pwd.assert_not_called()
    else:
        screen.app.set_pwd.assert_called_once_with()
        screen.app.check.assert_not_called()


def test_encr_reports_filesystem_error(screen):
    ui.flashlock_backend.has_marker.side_effect = OSError("denied")
    screen.app.encr()
    ui.messagebox.showerror.assert_called_once_with(
        "Error", "File operation failed: denied"
    )


def test_set_pwd_masks_inputs_and_submit_reads_values(screen, monkeypatch):
    screen.app.set_pwd()
    assert screen.app.win_set_pwd.caption == "Set Password"
    assert screen.app.input1.options["show"] == "*"
    assert screen.app.input2.options["show"] == "*"
    screen.app.psw1.set("password123")
    screen.app.psw2.set("password123")
    callback = Mock()
    monkeypatch.setattr(screen.app, "submit_set_pwd", callback)
    screen.button("Submit", screen.app.win_set_pwd).invoke()
    callback.assert_called_once_with("password123", "password123")


@pytest.mark.parametrize("number", [1, 2])
def test_set_pwd_visibility_checkboxes(screen, number):
    screen.app.set_pwd()
    checker = getattr(screen.app, f"chk{number}")
    entry = getattr(screen.app, f"input{number}")
    checkbox = getattr(screen.app, f"chbox{number}")
    checker.set(1)
    checkbox.invoke()
    assert entry.options["show"] == ""
    checker.set(0)
    checkbox.invoke()
    assert entry.options["show"] == "*"


@pytest.mark.parametrize("visible,expected", [(0, "*"), (1, "")])
def test_show_password(screen, visible, expected):
    entry = ui.tk.Entry(screen.root, show="*")
    screen.app.show_password(ui.tk.IntVar(value=visible), entry)
    assert entry.options["show"] == expected


@pytest.mark.parametrize("ok", [True, False])
def test_show_result_selects_correct_dialog(screen, ok):
    screen.app.show_result(ok, "result text")
    shown = ui.messagebox.showinfo if ok else ui.messagebox.showerror
    other = ui.messagebox.showerror if ok else ui.messagebox.showinfo
    shown.assert_called_once_with("Done" if ok else "Error", "result text")
    other.assert_not_called()


@pytest.mark.parametrize("mode", [1, 2])
def test_check_masks_password_and_routes_submit(screen, monkeypatch, mode):
    screen.app.check(mode)
    assert screen.app.win_check.caption == "Check Password"
    assert screen.app.input.options["show"] == "*"
    screen.app.chk.set(1)
    screen.app.chbox.invoke()
    assert screen.app.input.options["show"] == ""
    screen.app.psw.set("entered-password")
    callback = Mock()
    monkeypatch.setattr(screen.app, "verify_pwd", callback)
    screen.button("Submit", screen.app.win_check).invoke()
    callback.assert_called_once_with("entered-password", mode)


@pytest.mark.parametrize("reason", ["missing", "io_error"])
def test_check_does_not_open_dialog_when_marker_unavailable(screen, reason):
    if reason == "missing":
        ui.flashlock_backend.has_marker.return_value = False
    else:
        ui.flashlock_backend.has_marker.side_effect = OSError("denied")
    screen.app.check(2)
    assert not hasattr(screen.app, "win_check")
    ui.messagebox.showerror.assert_called_once()


@pytest.mark.parametrize("password", ["", "1234567"])
def test_submit_set_pwd_rejects_short_password(screen, password):
    screen.app.set_pwd()
    screen.app.submit_set_pwd(password, password)
    ui.flashlock_backend.encrypt.assert_not_called()
    ui.messagebox.showwarning.assert_called_once()
    assert not screen.app.win_set_pwd.closed


def test_submit_set_pwd_rejects_mismatch(screen):
    screen.app.set_pwd()
    screen.app.submit_set_pwd("password123", "different123")
    ui.flashlock_backend.encrypt.assert_not_called()
    ui.messagebox.showerror.assert_called_once()
    assert not screen.app.win_set_pwd.closed


@pytest.mark.parametrize(
    "result",
    [(True, "Encrypted"), (False, "Disk error"), OSError("denied")],
)
def test_submit_set_pwd_shows_backend_result(screen, result):
    screen.app.set_pwd()
    if isinstance(result, Exception):
        ui.flashlock_backend.encrypt.side_effect = result
    else:
        ui.flashlock_backend.encrypt.return_value = result
    screen.app.submit_set_pwd("12345678", "12345678")
    ui.flashlock_backend.encrypt.assert_called_once_with("12345678")
    assert screen.app.win_set_pwd.closed
    if isinstance(result, Exception):
        ui.messagebox.showerror.assert_called_once_with(
            "Error", "File operation failed: denied"
        )
    else:
        shown = (
            ui.messagebox.showinfo if result[0] else ui.messagebox.showerror
        )
        assert shown.call_args.args[1] == result[1]


@pytest.mark.parametrize(
    "mode,operation,other",
    [(1, "encrypt", "decrypt"), (2, "decrypt", "encrypt")],
)
@pytest.mark.parametrize(
    "result",
    [
        (True, "Done"),
        ui.FlashLockError("Wrong password"),
        OSError("denied"),
    ],
)
def test_verify_pwd_routes_operation_and_handles_result(
    screen, mode, operation, other, result
):
    screen.app.check(mode)
    backend = getattr(ui.flashlock_backend, operation)
    if isinstance(result, Exception):
        backend.side_effect = result
    else:
        backend.return_value = result
    screen.app.verify_pwd("entered-password", mode)
    backend.assert_called_once_with("entered-password")
    getattr(ui.flashlock_backend, other).assert_not_called()
    assert screen.app.win_check.closed
    if isinstance(result, OSError):
        expected = "File operation failed: denied"
    elif isinstance(result, ui.FlashLockError):
        expected = str(result)
    else:
        expected = result[1]
    shown = (
        ui.messagebox.showinfo
        if not isinstance(result, Exception) and result[0]
        else ui.messagebox.showerror
    )
    assert shown.call_args.args[1] == expected


def test_password_menu_requires_existing_password(screen):
    ui.flashlock_backend.has_marker.return_value = False
    count = len(screen.widgets)
    screen.app.password_menu()
    assert len(screen.widgets) == count
    ui.messagebox.showerror.assert_called_once()


def test_password_menu_routes_change_reset_and_cancel(screen, monkeypatch):
    monkeypatch.setattr(screen.app, "change_pwd", Mock())
    monkeypatch.setattr(screen.app, "reset_pwd", Mock())
    screen.app.password_menu()
    window = next(
        w
        for w in screen.widgets
        if getattr(w, "caption", "") == "Password options"
    )
    assert window.modal and window.owner is screen.root
    screen.button("Change — set a new password", window).invoke()
    screen.button("Reset — remove the password", window).invoke()
    screen.app.change_pwd.assert_called_once_with(window)
    screen.app.reset_pwd.assert_called_once_with(window)
    screen.button("Cancel", window).invoke()
    assert window.closed


def test_change_checks_files_after_password_entry(screen):
    ui.flashlock_backend.has_encrypted_files.return_value = True
    _, window, entries = open_change(screen)
    ui.flashlock_backend.has_encrypted_files.assert_not_called()
    screen.button("Change password", window).invoke()
    ui.flashlock_backend.change_password.assert_called_once()


def test_modal_password_windows(screen):
    screen.app.set_pwd()
    first = screen.app.win_set_pwd
    screen.app.set_pwd()
    assert first is screen.app.win_set_pwd and first.raised
    assert screen.app.win_set_pwd.modal
    screen.app.win_set_pwd.destroy()
    screen.app.check(2)
    assert screen.app.win_check.modal


def test_change_pwd_creates_masked_modal_form_and_cancel(screen):
    menu, window, entries = open_change(screen)
    assert menu.closed
    assert window.modal and window.owner is screen.root
    assert len(entries) == 3 and entries[0].focused
    assert all(e.options["show"] == "*" for e in entries)
    screen.button("Cancel", window).invoke()
    assert window.closed
    ui.flashlock_backend.change_password.assert_not_called()


def test_change_pwd_visibility_applies_to_all_fields(screen):
    _, window, entries = open_change(screen)
    checkbox = next(
        w
        for w in screen.widgets
        if w.parent is window and w.kind == "Checkbutton"
    )
    for value, expected in [(1, ""), (0, "*")]:
        checkbox.options["variable"].set(value)
        checkbox.invoke()
        assert all(e.options["show"] == expected for e in entries)


def test_change_pwd_mismatch_keeps_values_and_does_not_call_backend(screen):
    _, window, entries = open_change(screen)
    entries[2].value = "different123"
    screen.button("Change password", window).invoke()
    assert not window.closed
    assert entries[0].get() == "old-password"
    ui.flashlock_backend.change_password.assert_not_called()
    ui.messagebox.showerror.assert_called_once()


@pytest.mark.parametrize("submit_with_enter", [False, True])
def test_change_pwd_success_clears_fields_and_closes_window(
    screen, submit_with_enter
):
    _, window, entries = open_change(screen)
    if submit_with_enter:
        window.bindings["<Return>"](object())
    else:
        screen.button("Change password", window).invoke()
    ui.flashlock_backend.change_password.assert_called_once_with(
        "old-password", "new-password"
    )
    assert window.closed and all(e.get() == "" for e in entries)
    ui.messagebox.showinfo.assert_called_once_with("Done", "Changed")


@pytest.mark.parametrize(
    "message",
    [
        "Wrong current password.",
        "Use at least 8 characters.",
        "Decrypt your files first.",
        "Choose a different password.",
    ],
)
def test_change_pwd_backend_rejection_keeps_form_open(screen, message):
    _, window, entries = open_change(screen)
    ui.flashlock_backend.change_password.side_effect = ui.FlashLockError(
        message
    )
    screen.button("Change password", window).invoke()
    assert not window.closed and entries[1].get() == "new-password"
    ui.messagebox.showerror.assert_called_once_with(
        "Error", message, parent=window
    )
    ui.messagebox.showinfo.assert_not_called()


def test_reset_pwd_requires_marker(screen):
    ui.flashlock_backend.has_marker.return_value = False
    screen.app.reset_pwd()
    ui.messagebox.showerror.assert_called_once()
    ui.messagebox.askyesno.assert_not_called()
    ui.flashlock_backend.reset_password.assert_not_called()


def test_reset_pwd_cancel_confirmation(screen):
    ui.messagebox.askyesno.return_value = False
    screen.app.reset_pwd()
    ui.ResetDialog.assert_not_called()
    ui.flashlock_backend.reset_password.assert_not_called()


def test_reset_pwd_cancel_password_prompt(screen):
    ui.ResetDialog.return_value.result = None
    screen.app.reset_pwd()
    ui.flashlock_backend.reset_password.assert_not_called()


@pytest.mark.parametrize("with_menu", [True, False])
@pytest.mark.parametrize("ok", [True, False])
def test_reset_pwd_passes_current_password_and_handles_result(
    screen, with_menu, ok
):
    menu = ui.tk.Toplevel(screen.root) if with_menu else None
    if ok:
        ui.flashlock_backend.reset_password.return_value = (
            True,
            "reset result",
        )
    else:
        ui.flashlock_backend.reset_password.side_effect = ui.FlashLockError(
            "reset result"
        )
    screen.app.reset_pwd(menu)
    ui.flashlock_backend.reset_password.assert_called_once_with(
        "old-password"
    )
    ui.ResetDialog.assert_called_once_with(
        menu or screen.root, "Reset password"
    )
    if menu is not None:
        assert menu.closed is ok
    shown = ui.messagebox.showinfo if ok else ui.messagebox.showerror
    assert shown.call_args.args[1] == "reset result"


def test_reset_pwd_empty_password_is_checked_by_backend(screen):
    ui.ResetDialog.return_value.result = ""
    ui.flashlock_backend.reset_password.side_effect = ui.FlashLockError(
        "Wrong current password."
    )
    screen.app.reset_pwd()
    ui.flashlock_backend.reset_password.assert_called_once_with("")
    ui.messagebox.showerror.assert_called_once()


def test_reset_pwd_handles_filesystem_failure(screen):
    menu = ui.tk.Toplevel(screen.root)
    ui.flashlock_backend.reset_password.side_effect = PermissionError(
        "denied"
    )
    screen.app.reset_pwd(menu)
    assert not menu.closed
    ui.messagebox.showerror.assert_called_once_with(
        "Error",
        "File operation failed: denied",
    )


def test_main_constructs_app_and_starts_event_loop(screen, monkeypatch):
    root = Mock()
    monkeypatch.setattr(ui.tk, "Tk", Mock(return_value=root))
    constructor = Mock()
    monkeypatch.setattr(ui, "App", constructor)
    ui.main()
    constructor.assert_called_once_with(root)
    root.mainloop.assert_called_once_with()


def test_script_entrypoint_starts_mocked_window(screen):
    count = len(screen.widgets)
    runpy.run_path(ui.__file__, run_name="__main__")
    root = next(w for w in screen.widgets[count:] if w.kind == "Tk")
    assert root.caption == "Password check"
    root.mainloop.assert_called_once_with()


def test_reset_show_and_hide():
    dialog = Mock()
    dialog.visible.get.side_effect = [True, False]
    for mask in ("", "*"):
        ui.ResetDialog.toggle(dialog)
        dialog.entry.config.assert_called_with(show=mask)
    dialog.entry.get.return_value = "example"
    ui.ResetDialog.apply(dialog)
    assert dialog.result == "example"
    dialog.entry.delete.assert_called_once_with(0, ui.tk.END)
