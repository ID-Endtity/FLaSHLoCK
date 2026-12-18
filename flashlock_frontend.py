import tkinter as tk
from tkinter import Checkbutton, messagebox, simpledialog

import flashlock_backend
from flashlock_backend import FlashLockError


class ResetDialog(simpledialog.Dialog):
    """Request the current password with optional visibility.

    Attributes:
        entry: Masked password input.
        visible: Tk variable controlling visibility.
        result: Submitted password or None on cancellation.
    """

    def body(self, master):
        """Create controls.

        Args:
            master: Dialog content frame.

        Returns:
            Entry to receive keyboard focus.
        """
        tk.Label(master, text="Enter current password:").pack()
        self.entry = tk.Entry(master, width=40, show="*")
        self.entry.pack()
        self.visible = tk.BooleanVar(master=master)
        tk.Checkbutton(
            master, text="Show password", variable=self.visible,
            command=self.toggle,
        ).pack(anchor="w")
        return self.entry

    def toggle(self):
        """Update the password mask."""
        self.entry.config(show="" if self.visible.get() else "*")

    def apply(self):
        """Collect the confirmed password before closing."""
        self.result = self.entry.get()
        self.entry.delete(0, tk.END)


class App:
    """Tkinter interface for encrypting files and managing passwords.

    Attributes:
        root: Main Tk window.
        folder: Active working directory.
        win_set_pwd: Initial password dialog.
        psw1, psw2: New password and confirmation variables.
        input1, input2: Initial password fields.
        chk1, chk2: Visibility flags for the initial fields.
        chbox1, chbox2: Initial visibility controls.
        win_check: Existing password dialog.
        psw: Current password variable.
        input: Current password entry.
        chk: Current password visibility flag.
        chbox: Current password visibility control.
    """

    def __init__(self, root):
        """Initialize the main window and create its controls.

        Args:
            root: Tkinter root window owned by the application.
        """
        self.root = root
        self.root.title("Password check")
        self.folder = flashlock_backend.app_dir()
        self.root.geometry("500x300")
        self.root.resizable(False, False)
        self.menu()

    def menu(self):
        """Build the main window's buttons and working-directory label."""
        tk.Label(
            self.root,
            text=f"Working in directory: {self.folder}",
            justify="center",
            wraplength=460).pack(
            pady=10)
        tk.Button(
            self.root,
            text="Encrypt",
            width=24,
            command=self.encr).pack(
            pady=5)
        tk.Button(
            self.root,
            text="Decrypt",
            width=24,
            command=lambda: self.check(
                type=2)).pack(
            pady=5)  # type=1/2 = encrypt/decrypt
        tk.Button(
            self.root,
            text="Change Password",
            width=24,
            command=self.password_menu).pack(
            pady=5)
        tk.Button(
            self.root,
            text="Exit",
            width=24,
            command=self.root.destroy).pack(
            pady=5)

    def encr(self):
        """Start encryption setup or request the existing password."""
        try:
            if flashlock_backend.has_marker():
                self.check(type=1)
            else:
                self.set_pwd()
        except OSError as error:
            messagebox.showerror("Error", f"File operation failed: {error}")

    def _password_window(self, previous, title):
        """Open a modal password prompt or raise the existing one.

        Args:
            previous: Last window for this action, if any.
            title: Caption for a new prompt.

        Returns:
            New window, or None if the prompt was already open.
        """
        if previous is not None and previous.winfo_exists():
            previous.lift()
            return None
        window = tk.Toplevel(self.root)
        window.title(title)
        window.transient(self.root)
        window.grab_set()
        return window

    def set_pwd(self):
        """Open the first-run dialog for setting and confirming a password."""
        window = self._password_window(
            getattr(self, "win_set_pwd", None), "Set Password")
        if window is None:
            return
        self.win_set_pwd = window

        tk.Label(self.win_set_pwd, text="Enter your password:").pack(pady=5)

        self.psw1 = tk.StringVar()
        self.input1 = tk.Entry(
            self.win_set_pwd,
            textvariable=self.psw1,
            width=40,
            show="*")
        self.input1.pack(pady=0, padx=20, anchor="w")
        self.chk1 = tk.IntVar()
        self.chbox1 = Checkbutton(
            self.win_set_pwd,
            text="Show password",
            variable=self.chk1,
            onvalue=1,
            offvalue=0,
            command=lambda: self.show_password(
                self.chk1,
                self.input1))
        self.chbox1.pack(pady=0, padx=20, anchor="w")

        tk.Label(self.win_set_pwd, text="Confirm your password:").pack(pady=5)

        self.psw2 = tk.StringVar()
        self.input2 = tk.Entry(
            self.win_set_pwd,
            textvariable=self.psw2,
            width=40,
            show="*")
        self.input2.pack(pady=0, padx=20, anchor="w")
        self.chk2 = tk.IntVar()
        self.chbox2 = Checkbutton(
            self.win_set_pwd,
            text="Show password",
            variable=self.chk2,
            onvalue=1,
            offvalue=0,
            command=lambda: self.show_password(
                self.chk2,
                self.input2))
        self.chbox2.pack(pady=0, padx=20, anchor="w")

        tk.Button(
            self.win_set_pwd,
            text="Submit",
            width=24,
            command=lambda: self.submit_set_pwd(
                self.psw1.get(),
                self.psw2.get())).pack(
            pady=10)

    def show_password(self, checker, entry):
        """Toggle password visibility for an entry widget.

        Args:
            checker: Tk variable indicating whether the password is visible.
            entry: Entry widget whose visibility is changed.
        """
        entry.config(show="" if checker.get() else "*")

    def show_result(self, ok, message):
        """Show an operation result in an information or error dialog.

        Args:
            ok: Whether the operation succeeded.
            message: Result text to display.
        """
        if ok:
            messagebox.showinfo("Done", message)
        else:
            messagebox.showerror("Error", message)

    def check(self, type):  # type 1 = шифрование, type 2 = расшифровка
        """Open a password prompt for encryption or decryption.

        Args:
            type: One for encryption, two for decryption.
        """
        try:
            if not flashlock_backend.has_marker():
                raise FlashLockError(
                    "No password set yet. Click Encrypt first.")
        except FlashLockError as error:
            messagebox.showerror("Error", str(error))
            return
        except OSError as error:
            messagebox.showerror("Error", f"File operation failed: {error}")
            return

        window = self._password_window(
            getattr(self, "win_check", None), "Check Password")
        if window is None:
            return
        self.win_check = window

        tk.Label(self.win_check, text="Enter your password:").pack(pady=5)

        self.psw = tk.StringVar()
        self.input = tk.Entry(
            self.win_check,
            textvariable=self.psw,
            width=40,
            show="*")
        self.input.pack(pady=0, padx=20, anchor="w")

        self.chk = tk.IntVar()
        self.chbox = Checkbutton(
            self.win_check,
            text="Show password",
            variable=self.chk,
            onvalue=1,
            offvalue=0,
            command=lambda: self.show_password(
                self.chk,
                self.input))
        self.chbox.pack(pady=0, padx=20, anchor="w")

        tk.Button(
            self.win_check,
            text="Submit",
            width=24,
            command=lambda: self.verify_pwd(
                self.psw.get(),
                type)).pack(
            pady=10)

    def submit_set_pwd(self, pwd1, pwd2):
        """Validate the first password and begin encryption.

        Args:
            pwd1: New password.
            pwd2: Confirmation of the new password.
        """
        if len(pwd1) < 8:
            messagebox.showwarning(
                "Weak password",
                "Use at least 8 characters.")
            return
        try:
            if pwd1 != pwd2:
                raise FlashLockError("Passwords don't match.")
            self.win_set_pwd.destroy()
            ok, message = flashlock_backend.encrypt(pwd1)
        except FlashLockError as error:
            self.show_result(False, str(error))
            return
        except OSError as error:
            self.show_result(False, f"File operation failed: {error}")
            return
        self.show_result(ok, message)

    def verify_pwd(self, entered, type):
        """Run encryption or decryption with the entered password.

        Args:
            entered: Password entered by the user.
            type: One for encryption, two for decryption.
        """
        self.win_check.destroy()
        try:
            ok, message = flashlock_backend.encrypt(
                entered) if type == 1 else flashlock_backend.decrypt(entered)
        except FlashLockError as error:
            self.show_result(False, str(error))
            return
        except OSError as error:
            self.show_result(False, f"File operation failed: {error}")
            return
        self.show_result(ok, message)

    def password_menu(self):
        """Show the password change and reset choices."""
        try:
            if not flashlock_backend.has_marker():
                raise FlashLockError(
                    "No password set yet. Click Encrypt first.")
        except FlashLockError as error:
            messagebox.showerror("Error", str(error))
            return
        except OSError as error:
            messagebox.showerror("Error", f"File operation failed: {error}")
            return
        window = tk.Toplevel(self.root)
        window.title("Password options")
        window.transient(self.root)
        window.grab_set()
        tk.Label(
            window,
            text="Choose a password action:").pack(
            padx=25,
            pady=12)
        tk.Label(
            window,
            text="Decrypt your files before either action.").pack(
            padx=25,
            pady=5)
        tk.Button(
            window,
            text="Change — set a new password",
            width=35,
            command=lambda: self.change_pwd(window)).pack(
            padx=25,
            pady=5)
        tk.Button(window, text="Reset — remove the password", width=35,
                  command=lambda: self.reset_pwd(window)).pack(padx=25, pady=5)
        tk.Button(window, text="Cancel", command=window.destroy).pack(pady=12)

    def change_pwd(self, menu_window):
        """Open and process the password-change dialog.

        Args:
            menu_window: Password-choice dialog replaced by the form.
        """
        menu_window.destroy()
        window = tk.Toplevel(self.root)
        window.title("Change Password")
        window.transient(self.root)
        window.grab_set()
        entries = []
        for label in (
            "Current password:",
            "New password (8+ characters):",
                "Confirm new password:"):
            tk.Label(
                window,
                text=label).pack(
                padx=20,
                pady=(
                    10,
                    2),
                anchor="w")
            entry = tk.Entry(window, width=40, show="*")
            entry.pack(padx=20)
            entries.append(entry)
        visible = tk.IntVar(master=window)
        tk.Checkbutton(
            window,
            text="Show passwords",
            variable=visible,
            command=lambda: [
                self.show_password(
                    visible,
                    e) for e in entries]).pack(
            pady=8)

        def submit():
            """Validate password confirmation and submit the change."""
            current, new, confirm = (entry.get() for entry in entries)
            try:
                if new != confirm:
                    raise FlashLockError("New passwords don't match.")
                ok, message = flashlock_backend.change_password(current, new)
            except FlashLockError as error:
                messagebox.showerror("Error", str(error), parent=window)
                return
            except OSError as error:
                messagebox.showerror(
                    "Error", f"File operation failed: {error}", parent=window)
                return
            if ok:
                for entry in entries:
                    entry.delete(0, tk.END)
                window.destroy()
                self.show_result(ok, message)
            else:
                messagebox.showerror("Error", message, parent=window)

        tk.Button(
            window,
            text="Change password",
            width=24,
            command=submit).pack(
            pady=5)
        tk.Button(
            window,
            text="Cancel",
            command=window.destroy).pack(
            pady=(
                0,
                12))
        window.bind("<Return>", lambda event: submit())
        entries[0].focus_set()

    def reset_pwd(self, menu_window=None):
        """Confirm and perform password reset.

        Args:
            menu_window: Optional password-choice dialog to close on success.
        """
        try:
            if not flashlock_backend.has_marker():
                raise FlashLockError("No password set yet.")
        except FlashLockError as error:
            self.show_result(False, str(error))
            return
        except OSError as error:
            self.show_result(False, f"File operation failed: {error}")
            return
        if not messagebox.askyesno(
            "Reset password",
            "Remove the current password?\n"
            "This does not recover a forgotten password or decrypt files.",
                parent=menu_window or self.root):
            return
        parent = menu_window or self.root
        current = ResetDialog(parent, "Reset password").result
        if menu_window is not None:
            menu_window.grab_set()
        if current is None:
            return
        try:
            ok, message = flashlock_backend.reset_password(current)
        except FlashLockError as error:
            self.show_result(False, str(error))
            return
        except OSError as error:
            self.show_result(False, f"File operation failed: {error}")
            return
        if ok and menu_window is not None:
            menu_window.destroy()
        self.show_result(ok, message)


def main():
    """Create the Tkinter root window and start the event loop."""
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
