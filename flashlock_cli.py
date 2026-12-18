"""Command-line interface for FlashLock."""

import argparse
import getpass
import sys

import flashlock_backend as backend
from flashlock_backend import FlashLockError


def open_frontend(*, choose_directory=False):
    """Launch the Tkinter interface and report startup failures.

    Args:
        choose_directory: Ask for the data folder when opened from Finder.

    Returns:
        Process-style status code: zero on success, one on failure.
    """
    try:
        import tkinter as tk
        from flashlock_frontend import App
    except Exception as error:
        print(
            f"Could not open the graphical interface: {error}",
            file=sys.stderr)
        return 1
    try:
        root = tk.Tk()
        if choose_directory:
            from tkinter import filedialog

            root.withdraw()
            directory = filedialog.askdirectory(
                parent=root, title="Choose a folder for FlashLock",
                mustexist=True)
            if not directory:
                root.destroy()
                return 0
            root.deiconify()
        else:
            directory = None
        with backend.use_working_directory(directory):
            App(root)
            root.mainloop()
    except Exception as error:
        print(f"Could not run the graphical interface: {error}",
              file=sys.stderr)
        return 1
    return 0


def interactive_menu():
    """Run the interactive terminal menu until the user exits.

    Returns:
        Process-style status code.
    """
    while True:
        print("\nFlashLock")
        print(f"Directory: {backend.app_dir()}")
        print("1. Encrypt files")
        print("2. Decrypt files")
        print("3. Change password")
        print("4. Reset password")
        print("5. Open graphical interface")
        print("6. Status")
        print("0. Exit")
        try:
            choice = input("Select an option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "0":
            return 0
        if choice == "5":
            return open_frontend()
        commands = {
            "1": "encrypt", "2": "decrypt", "3": "change-password",
            "4": "reset-password", "6": "status",
        }
        command = commands.get(choice)
        if command is None:
            print("Unknown option. Choose a number from the menu.")
            continue
        result = run(argparse.Namespace(command=command, yes=False))
        if result:
            print("Operation failed.")


def password(prompt):
    """Read a password without displaying it in the terminal.

    Args:
        prompt: Prompt shown before reading input.

    Returns:
        Entered password.

    Raises:
        SystemExit: If input is cancelled with Ctrl+C or EOF.
    """
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
        raise SystemExit(130)


def run(args):
    """Run one CLI command and convert filesystem errors to a status code.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Zero on success, one on failure.
    """
    try:
        return _run(args)
    except FlashLockError as error:
        print(error, file=sys.stderr)
        return 1
    except OSError as error:
        print(f"File operation failed: {error}", file=sys.stderr)
        return 1


def _run(args):
    """Execute a parsed command after collecting any required passwords.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Zero on success, one on failure.
    """
    if args.command == "encrypt":
        if backend.has_marker():
            secret = password("Password: ")
        else:
            secret = password("Create password (8+ characters): ")
            if len(secret) < 8:
                raise FlashLockError("Use at least 8 characters.")
            if secret != password("Confirm password: "):
                raise FlashLockError("Passwords don't match.")
        ok, message = backend.encrypt(secret)
    elif args.command == "decrypt":
        secret = password("Password: ")
        ok, message = backend.decrypt(secret)
    elif args.command == "change-password":
        current = password("Current password: ")
        new = password("New password (8+ characters): ")
        if new != password("Confirm new password: "):
            raise FlashLockError("New passwords don't match.")
        ok, message = backend.change_password(current, new)
    elif args.command == "reset-password":
        if not backend.has_marker():
            raise FlashLockError("No password set yet.")
        secret = password("Current password: ")
        if not args.yes:
            try:
                answer = input(
                    "Remove password metadata? This does not decrypt files. "
                    "[y/N]")
            except (EOFError, KeyboardInterrupt) as error:
                raise FlashLockError("Cancelled.") from error
            if answer.strip().lower() not in {"y", "yes"}:
                print("Cancelled.")
                return 0
        ok, message = backend.reset_password(secret)
    else:  # status
        print(f"Directory: {backend.app_dir()}")
        print(f"Password set: {'yes' if backend.has_marker() else 'no'}")
        try:
            encrypted = backend.has_encrypted_files()
        except OSError as error:
            print(f"Could not check encrypted files: {error}", file=sys.stderr)
            return 1
        print(f"Encrypted files present: {'yes' if encrypted else 'no'}")
        return 0

    print(message)
    return 0 if ok else 1


def add_directory_argument(parser, default=argparse.SUPPRESS):
    """Register a directory option on the main parser or a subcommand.

    Args:
        parser: Parser that accepts the option.
        default: Value to use when the option is omitted.
    """
    parser.add_argument(
        "-d", "--directory", metavar="PATH", default=default,
        help="use PATH for files and password metadata",
    )


def main():
    """Parse command-line arguments and dispatch the requested operation.

    Returns:
        Process-style status code.
    """
    parser = argparse.ArgumentParser(
        prog="flashlock",
        description=("Encrypt and decrypt files in FlashLock's "
                     "working directory."),
    )
    add_directory_argument(parser, default=None)
    subparsers = parser.add_subparsers(dest="command")
    for command in ("encrypt", "decrypt", "change-password", "status"):
        add_directory_argument(subparsers.add_parser(command))
    reset = subparsers.add_parser("reset-password")
    add_directory_argument(reset)
    reset.add_argument(
        "--yes",
        action="store_true",
        help="skip the confirmation prompt")
    args = parser.parse_args()
    try:
        with backend.use_working_directory(args.directory):
            del args.directory
            if args.command is None:
                return interactive_menu()
            return run(args)
    except (OSError, RuntimeError) as error:
        print(f"Could not use working directory: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    if (sys.platform == "darwin" and getattr(sys, "frozen", False)
            and not sys.argv[1:] and not (sys.stdin and sys.stdin.isatty())):
        raise SystemExit(open_frontend(choose_directory=True))
    raise SystemExit(main())
