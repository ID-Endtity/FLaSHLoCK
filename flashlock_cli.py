"""Интерфейс командной строки FlashLock."""

import argparse
import getpass
import sys

import flashlock_backend as backend
from flashlock_backend import FlashLockError


def open_frontend(*, choose_directory=False):
    """Запустить интерфейс Tkinter и сообщить об ошибках запуска.

    Args:
        choose_directory: Запросить папку данных при запуске из Finder.

    Returns:
        Код завершения процесса: 0 при успехе, 1 при ошибке.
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
    """Показывать меню терминала, пока пользователь не выйдет.

    Returns:
        Код завершения процесса.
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
    """Запросить пароль, не отображая его в терминале.

    Args:
        prompt: Текст запроса перед вводом.

    Returns:
        Введённый пароль.

    Raises:
        SystemExit: Если ввод отменён сочетанием Ctrl+C или завершением потока.
    """
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
        raise SystemExit(130)


def run(args):
    """Выполнить команду CLI и преобразовать ошибки файловой системы
    в код завершения.

    Args:
        args: Разобранные аргументы командной строки.

    Returns:
        0 при успехе, 1 при ошибке.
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
    """Выполнить команду после запроса необходимых паролей.

    Args:
        args: Разобранные аргументы командной строки.

    Returns:
        0 при успехе, 1 при ошибке.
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
    else:  # команда проверки состояния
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
    """Добавить аргумент папки в основной парсер или подкоманду.

    Args:
        parser: Парсер для регистрации аргумента.
        default: Значение, если аргумент не задан.
    """
    parser.add_argument(
        "-d", "--directory", metavar="PATH", default=default,
        help="use PATH for files and password metadata",
    )


def main():
    """Разобрать аргументы командной строки и вызвать нужную операцию.

    Returns:
        Код завершения процесса.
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
