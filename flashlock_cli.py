"""Command-line interface for FlashLock."""

import argparse
import getpass
import sys

import flashlock_backend as backend


def open_frontend():
    """Start the Tkinter frontend from the CLI menu."""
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
        App(root)
        root.mainloop()
    except Exception as error:
        print(f"Could not run the graphical interface: {error}",
              file=sys.stderr)
        return 1
    return 0


def interactive_menu():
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
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
        raise SystemExit(130)


def run(args):
    try:
        return _run(args)
    except OSError as error:
        print(f"File operation failed: {error}", file=sys.stderr)
        return 1


def _run(args):
    if args.command == "encrypt":
        if backend.has_marker():
            secret = password("Password: ")
        else:
            secret = password("Create password (8+ characters): ")
            if len(secret) < 8:
                print("Use at least 8 characters.", file=sys.stderr)
                return 1
            if secret != password("Confirm password: "):
                print("Passwords don't match.", file=sys.stderr)
                return 1
        ok, message = backend.encrypt(secret)
    elif args.command == "decrypt":
        secret = password("Password: ")
        ok, message = backend.decrypt(secret)
    elif args.command == "change-password":
        current = password("Current password: ")
        new = password("New password (8+ characters): ")
        if new != password("Confirm new password: "):
            print("New passwords don't match.", file=sys.stderr)
            return 1
        ok, message = backend.change_password(current, new)
    elif args.command == "reset-password":
        if not backend.has_marker():
            print("No password set yet.", file=sys.stderr)
            return 1
        secret = password("Current password: ")
        if not args.yes:
            answer = input(
                "Remove password metadata? This does not decrypt files. "
                "[y/n]")
            if answer.strip().lower() not in {"", "y", "yes"}:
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


def main():
    parser = argparse.ArgumentParser(
        prog="flashlock",
        description=("Encrypt and decrypt files in FlashLock's "
                     "application directory."),
    )
    subparsers = parser.add_subparsers(dest="command")
    for command in ("encrypt", "decrypt", "change-password", "status"):
        subparsers.add_parser(command)
    reset = subparsers.add_parser("reset-password")
    reset.add_argument(
        "--yes",
        action="store_true",
        help="skip the confirmation prompt")
    args = parser.parse_args()
    if args.command is None:
        return interactive_menu()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
