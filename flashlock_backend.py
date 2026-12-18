"""FlashLock backend — вся логика шифрования, без интерфейса.

Фронтенд запрашивает пароль, а затем вызывает функции шифрования или
расшифрования из этого модуля.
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
    """Ошибка операции с сообщением для пользователя CLI или GUI."""


def app_dir():
    """Вернуть папку FlashLock для данных и зашифрованных файлов.

    Returns:
        Абсолютный путь к папке приложения.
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
    """Определить служебную папку проекта или комплект Windows.

    Args:
        path: Проверяемая папка.

    Returns:
        True, если папка содержит защищённые файлы приложения или проекта.
    """
    if path.name == "_internal" and getattr(sys, "frozen", False):
        return path.resolve() == Path(__file__).resolve().parent
    if path.name not in PROTECTED_PROJECT_DIRS:
        return False
    parent = path.parent.resolve()
    return (parent == Path(__file__).resolve().parent
            or all((parent / module).is_file() for module in SOURCE_MODULES))


def resolve_working_directory(directory):
    """Преобразовать указанный пользователем путь в существующую папку.

    Args:
        directory: Абсолютный или относительный путь, возможно с тильдой.

    Returns:
        Абсолютный путь к выбранной папке.

    Raises:
        OSError: Если папка отсутствует, недоступна или зарезервирована
            проектом.
        RuntimeError: Если не удалось определить домашнюю папку.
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
    """Установить рабочую папку для одного вызова CLI.

    Args:
        directory: Путь к существующей папке или None для значения
            по умолчанию.

    Yields:
        Активная папка для операций backend.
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
    """Прочитать соль для ключа или создать её при первом запуске.

    Args:
        folder: Папка, в которой хранится файл соли.

    Returns:
        Существующая или только что созданная соль длиной 16 байт.

    Raises:
        OSError: Если не удалось прочитать или создать файл соли.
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
    """Получить ключ шифрования длиной 32 байта через PBKDF2-HMAC-SHA256.

    Args:
        password: Пароль пользователя в виде текста.
        salt: Байты соли для получения ключа.

    Returns:
        Полученный ключ длиной 32 байта.
    """
    password_bytes = password.encode("utf-8")
    derived_key = hashlib.pbkdf2_hmac(
        "sha256", password_bytes, salt, ITERATIONS, dklen=32
    )
    return derived_key


def fernet_key(raw_key):
    """Закодировать ключ в формате URL-safe Base64, который требует Fernet.

    Args:
        raw_key: Исходный ключ шифрования длиной 32 байта.

    Returns:
        Ключ, закодированный в URL-safe Base64.
    """
    encoded_key = base64.urlsafe_b64encode(raw_key)
    return encoded_key


def make_marker(raw_key):
    """Создать HMAC-маркер для проверки пароля.

    Args:
        raw_key: Полученный ключ шифрования.

    Returns:
        Хеш HMAC-SHA256 длиной 32 байта.
    """
    marker_tag = hmac.new(raw_key, MARKER_MSG, hashlib.sha256).digest()
    return marker_tag


def write_marker(folder, raw_key):
    """Записать маркер проверки пароля в папку приложения.

    Args:
        folder: Папка, в которую записывается маркер.
        raw_key: Ключ шифрования для создания маркера.

    Raises:
        OSError: Если не удалось записать маркер.
    """
    marker_tag = make_marker(raw_key)
    with open(os.path.join(folder, MARKER_FILE), "wb") as file:
        file.write(marker_tag)


def check_marker(folder, raw_key):
    """Проверить, соответствует ли ключ сохранённому маркеру пароля.

    Args:
        folder: Папка с маркером.
        raw_key: Проверяемый ключ шифрования.

    Returns:
        True, если маркер совпадает, иначе False.

    Raises:
        OSError: Если не удалось прочитать существующий маркер.
    """
    marker_path = os.path.join(folder, MARKER_FILE)
    if not os.path.exists(marker_path):
        return False  # маркера ещё нет — проверять нечего
    with open(marker_path, "rb") as file:
        stored_marker = file.read()
    expected_marker = make_marker(raw_key)
    return hmac.compare_digest(stored_marker, expected_marker)


def has_marker():
    """Проверить, сохранён ли маркер пароля FlashLock.

    Returns:
        True, если маркер есть в папке приложения.
    """
    return os.path.exists(os.path.join(app_dir(), MARKER_FILE))


def secure_delete(path):
    """По возможности перезаписать и удалить файл либо удалить ссылку.

    Перезапись не гарантирует физическое стирание на флеш-накопителях:
    контроллер может сохранить предыдущие блоки из-за выравнивания износа.

    Args:
        path: Файл или символическая ссылка для удаления.

    Raises:
        OSError: Если путь не удалось удалить.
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
        pass  # если перезаписать не удалось, ниже просто удалим файл
    os.remove(path)


def make_payload(path):
    """Собрать данные для шифрования файла или символической ссылки.

    Args:
        path: Исходный файл или символическая ссылка.

    Returns:
        Словарь с содержимым и метаданными файла либо целью ссылки.

    Raises:
        OSError: Если не удалось проверить или прочитать источник.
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
    """Восстановить файл или символическую ссылку из расшифрованных данных.

    Args:
        root: Папка назначения.
        original_name: Исходное имя. Если оно занято, добавляется номер.
        payload: Расшифрованные данные файла или ссылки.

    Raises:
        OSError: Если не удалось создать элемент или восстановить его
            метаданные.
        KeyError: Если в данных отсутствуют обязательные поля.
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
    """Записать восстановленный элемент по свободному пути.

    Args:
        root: Папка для временного файла.
        target_path: Полный путь назначения.
        payload: Расшифрованные данные файла или ссылки.

    Raises:
        OSError: Если не удалось создать элемент или восстановить его
            метаданные.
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
            # Windows не заменяет уже существующий файл.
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
            # FAT/exFAT не поддерживают создание жёстких ссылок.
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
    """Проверить, имеет ли путь Windows атрибут hidden или system.

    Args:
        path: Проверяемый путь в файловой системе.

    Returns:
        True, если у пути есть атрибут hidden или system.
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
    """Определить, нужно ли исключить элемент из обработки.

    Args:
        path: Полный путь к элементу файловой системы.
        name: Имя элемента.
        platform: Идентификатор платформы или текущая платформа по умолчанию.

    Returns:
        True для скрытых файлов или элементов Windows с атрибутом
        hidden/system.
    """
    if name.startswith("."):
        return True
    if platform is None:
        platform = sys.platform
    return platform == "win32" and _windows_hidden_or_system(path)


def visible_directory(path, name):
    """Проверить, нужно ли обходить папку.

    Args:
        path: Полный путь к папке.
        name: Имя папки.

    Returns:
        False для скрытых элементов, пакетов приложений, кэша Python,
        настроек проекта, тестов, документации и папок сборки.
    """
    if name == "__pycache__":
        return False
    if _is_protected_directory(Path(path)):
        return False
    return not is_hidden_entry(path, name) and not name.endswith(".app")


def raise_walk_error(error):
    """Повторно выбросить ошибку, полученную от ``os.walk``.

    Args:
        error: Ошибка файловой системы при обходе папок.

    Raises:
        OSError: Всегда выбрасывает переданную ошибку.
    """
    raise error


def decode_directory_name(cipher, name):
    """Расшифровать и проверить имя папки с суффиксом FlashLock.

    Args:
        cipher: Шифр Fernet для текущего ключа.
        name: Зашифрованное имя элемента папки.

    Returns:
        Исходное имя папки либо None для чужого или неверного токена.

    Raises:
        ValueError: Если верный токен содержит небезопасный компонент пути.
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
    """Зашифровать видимые файлы и имена папок внутри указанной папки.

    Args:
        folder: Корневая папка для обработки.
        key: Ключ Fernet в формате URL-safe.

    Returns:
        Количество зашифрованных файлов.

    Raises:
        OSError: Если не удался обход или операция с файловой системой.
        ValueError: Если зашифрованное имя папки небезопасно.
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
    """Остановить операцию, если у файла с токеном потеряно исходное имя.

    Args:
        path: Проверяемый файл в рабочей папке.
        cipher: Экземпляр Fernet для проверенного пароля.

    Raises:
        FlashLockError: Если нужно восстановить зашифрованное имя файла.
        OSError: Если не удалось проверить файл.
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
    """Расшифровать файлы FlashLock и восстановить имена папок.

    Args:
        folder: Корневая папка для обработки.
        key: Ключ Fernet в формате URL-safe.

    Returns:
        Количество восстановленных файлов.

    Raises:
        OSError: Если не удался обход или операция с файловой системой.
        ValueError: Если данные повреждены или имеют неподдерживаемый формат.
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
    """Зашифровать файлы в папке приложения с помощью пароля.

    Args:
        password: Пароль для получения ключа шифрования.

    Returns:
        Пара из признака успеха и сообщения для пользователя.

    Raises:
        FlashLockError: Если пароль неверен или данные не прошли проверку.
        OSError: Если операция с файловой системой завершилась ошибкой.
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
    """Расшифровать файлы в папке приложения с помощью пароля.

    Args:
        password: Пароль для получения ключа расшифрования.

    Returns:
        Пара из признака успеха и сообщения для пользователя.

    Raises:
        FlashLockError: Если пароль неверен или данные не прошли проверку.
        OSError: Если операция с файловой системой завершилась ошибкой.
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
    """Проверить, есть ли зашифрованные файлы или папки.

    Args:
        key: Необязательный ключ Fernet для пропуска чужих файлов ``.enc``.

    Returns:
        True, если найдены зашифрованные элементы.

    Raises:
        OSError: Если не удался обход папок.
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
    """Найти зашифрованные элементы, созданные указанным ключом.

    Args:
        folder: Дерево папок для проверки.
        key: Ключ Fernet в формате URL-safe.

    Returns:
        True, если расшифровалось хотя бы одно имя FlashLock.

    Raises:
        OSError: Если не удался обход папок.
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
    """Изменить маркер пароля после расшифрования всех данных FlashLock.

    Args:
        current_password: Текущий пароль.
        new_password: Новый пароль длиной не менее восьми символов.

    Returns:
        Пара из признака успеха и сообщения для пользователя.

    Raises:
        FlashLockError: Если пароль неверен или данные не прошли проверку.
        OSError: Если операция с файловой системой завершилась ошибкой.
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
    """Удалить данные пароля после проверки текущего пароля.

    Args:
        current_password: Пароль для проверки маркера.

    Returns:
        Пара из признака успеха и сообщения для пользователя.

    Raises:
        FlashLockError: Если пароль неверен или данные не прошли проверку.
        OSError: Если операция с файловой системой завершилась ошибкой.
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
