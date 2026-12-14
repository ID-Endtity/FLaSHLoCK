"""FlashLock backend — вся логика шифрования, без интерфейса.

Фронтенд (frontend.py) запрашивает и проверяет пароль, а затем вызывает
backend.encrypt() или backend.decrypt(). Всё остальное находится здесь.
"""

import base64
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile

from cryptography.fernet import Fernet, InvalidToken

SALT_FILE = ".flashlock_salt"      # файл с солью (16 случайных байт)
MARKER_FILE = ".flashlock_marker"  # файл-маркер для проверки пароля
DIRECTORY_SUFFIX = ".dir.enc"
MARKER_MSG = b"flashlock-v1"       # фиксированная строка, из которой считается маркер
ITERATIONS = 200_000               # сколько раз PBKDF2 повторяет хеш (защита от перебора пароля)

# Файлы проекта и запускаемые файлы, которые нельзя шифровать вместе с данными.
# Скрытые имена и каталоги пропускаются отдельно в encrypt_folder().
PROTECTED_NAMES = {
    SALT_FILE,
    MARKER_FILE,
    # Source entry points and project files.
    "flashlock", "flashlock.exe", "FlashLock", "FlashLock.exe",
    "flashlock.py", "flashlock_cli.py", "flashlock_frontend.py",
    "flashlock_backend.py", "frontend.py", "backend.py",
    "README.md", "requirements.txt", "build.sh",
    "test_backend.py", "test_password_change.py",
    # Packaged app bundles and common build output directories are skipped by
    # directory filtering below; these names protect files if copied as files.
    "FlashLock.app",
}


def app_dir():
    """Возвращает папку, в которой лежит программа (корень флешки)."""
    if getattr(sys, "frozen", False):
        # Программа собрана PyInstaller'ом и запущена как .app/.exe,
        # поэтому sys.executable указывает на исполняемый файл, а не на .py.
        if sys.platform == "darwin":
            # На macOS исполняемый файл лежит внутри пакета .app:
            #   .../FlashLock.app/Contents/MacOS/FlashLock
            # Поднимаемся на 3 уровня вверх до самого .app, затем ещё на один —
            # получаем папку, в которой лежит .app (это и есть корень флешки).
            bundle = os.path.abspath(os.path.join(sys.executable, "..", "..", ".."))
            return os.path.dirname(bundle)
        # Windows: папка рядом с .exe.
        return os.path.dirname(sys.executable)
    # Запуск из исходника (python backend.py): папка рядом с этим файлом.
    return os.path.dirname(os.path.abspath(__file__))


def get_salt(folder):
    """Читает файл соли, либо создаёт новую 16-байтную соль при первом запуске.

    Соль — случайное число, которое лежит на флешке открыто. Оно нужно, чтобы
    один и тот же пароль давал РАЗНЫЙ ключ на разных флешках.
    """
    salt_path = os.path.join(folder, SALT_FILE)
    if os.path.exists(salt_path):
        # Соль уже создана раньше — просто читаем её (она никогда не меняется).
        with open(salt_path, "rb") as file:
            existing_salt = file.read()
        return existing_salt
    # Первый запуск: генерируем 16 случайных байт и сохраняем их в файл.
    new_salt = os.urandom(16)
    with open(salt_path, "wb") as file:
        file.write(new_salt)
    return new_salt


def derive_key(password, salt):
    """Превращает пароль + соль в 32 сырых байта ключа через PBKDF2."""
    password_bytes = password.encode("utf-8")
    derived_key = hashlib.pbkdf2_hmac(
        "sha256", password_bytes, salt, ITERATIONS, dklen=32
    )
    return derived_key


def fernet_key(raw_key):
    """Оборачивает сырые байты ключа в ключ Fernet (base64).

    Fernet ожидает ключ в виде base64-строки, а не сырых байтов,
    поэтому кодируем 32 байта в base64.
    """
    encoded_key = base64.urlsafe_b64encode(raw_key)
    return encoded_key


def make_marker(raw_key):
    """Считает 32-байтный HMAC-тег по фиксированной строке с помощью ключа.

    Это «маркер» — значение, по которому программа проверяет правильность
    пароля, НЕ храня сам пароль.
    """
    marker_tag = hmac.new(raw_key, MARKER_MSG, hashlib.sha256).digest()
    return marker_tag


def write_marker(folder, raw_key):
    """Записывает маркер в файл .flashlock_marker.

    Вызывается при ПЕРВОМ шифровании, чтобы «запомнить» правильный пароль.
    """
    marker_tag = make_marker(raw_key)
    with open(os.path.join(folder, MARKER_FILE), "wb") as file:
        file.write(marker_tag)


def check_marker(folder, raw_key):
    """Проверяет, совпадает ли сохранённый маркер с текущим ключом.

    Возвращает True, если пароль правильный, и False — если неправильный
    или маркера ещё нет.
    """
    marker_path = os.path.join(folder, MARKER_FILE)
    if not os.path.exists(marker_path):
        return False  # маркера ещё нет — проверять нечего
    with open(marker_path, "rb") as file:
        stored_marker = file.read()
    # Считаем маркер заново из текущего ключа и сравниваем.
    expected_marker = make_marker(raw_key)
    # hmac.compare_digest сравнивает за постоянное время (защита от атаки по времени).
    return hmac.compare_digest(stored_marker, expected_marker)


def has_marker():
    """Возвращает True, если маркер уже существует (пароль уже установлен).

    Фронтенд использует это, чтобы после перезапуска программы понять,
    что пароль уже задан, и спрашивать его повторно, а не предлагать
    задать заново.
    """
    return os.path.exists(os.path.join(app_dir(), MARKER_FILE))


def secure_delete(path):
    """Перезаписывает файл случайным мусором, затем удаляет его.

    Обычный os.remove только убирает запись из каталога — байты остаются на
    диске, и их можно восстановить программами-реаниматорами. Перезапись
    уничтожает оригинальное содержимое перед удалением.

    Честная оговорка: на SSD и флешках это не даёт жёсткой гарантии —
    контроллер (wear leveling) может записать мусор в другую ячейку, а старые
    данные оставить лежать. На HDD работает надёжно.
    """
    if os.path.islink(path):
        os.remove(path)
        return
    try:
        with open(path, "r+b") as file:
            length = os.path.getsize(path)
            file.write(os.urandom(length))
    except OSError:
        pass  # если перезаписать не вышло — ниже просто удалим
    os.remove(path)


def make_payload(path):
    """Собирает метаданные и содержимое файла в словарь перед шифрованием.

    Для символической ссылки сохраняем её цель, а не содержимое —
    чтобы после расшифровки ссылка восстановилась как ссылка.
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
    """Восстанавливает файл (или символическую ссылку) и его метаданные."""
    target_path = os.path.join(root, original_name)
    if payload["type"] == "symlink":
        os.symlink(payload["target"], target_path)
        return
    with open(target_path, "xb") as file:
        file.write(base64.b64decode(payload["data"]))
    # Время ставим до chmod — чтобы потом снятие прав на запись не помешало.
    os.utime(target_path, (payload["atime"], payload["mtime"]))
    os.chmod(target_path, payload["mode"])


def visible_directory(name):
    return not name.startswith(".") and not name.endswith(".app")


def decode_directory_name(cipher, name):
    if not name.endswith(DIRECTORY_SUFFIX):
        return None
    try:
        original_name = cipher.decrypt(name[:-len(DIRECTORY_SUFFIX)].encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError):
        return None
    if (original_name in ("", ".", "..") or "\0" in original_name
            or os.path.basename(original_name) != original_name
            or os.path.splitdrive(original_name)[0]):
        raise ValueError(f"Invalid encrypted directory name: {name}")
    return original_name


def encrypt_folder(folder, key):
    """Шифрует каждый файл в папке: содержимое, метаданные и имя."""
    cipher = Fernet(key)
    count = 0  # сколько файлов зашифровано
    for root, dirs, files in os.walk(folder):
        # Не заходим в скрытые папки (.venv, .git, .Trashes...) и в .app.
        dirs[:] = [name for name in dirs if visible_directory(name)]
        for name in dirs[:]:
            path = os.path.join(root, name)
            if os.path.islink(path):
                dirs.remove(name)
                files.append(name)
                continue
            if decode_directory_name(cipher, name) is not None:
                continue
            encrypted_name = cipher.encrypt(name.encode("utf-8")).decode("ascii") + DIRECTORY_SUFFIX
            destination = os.path.join(root, encrypted_name)
            if os.path.lexists(destination):
                raise FileExistsError(destination)
            os.rename(path, destination)
            dirs[dirs.index(name)] = encrypted_name
        for name in files:
            # Пропускаем скрытые файлы, уже зашифрованные (.enc) и защищённые.
            if name.startswith(".") or name.endswith(".enc") or name in PROTECTED_NAMES:
                continue
            path = os.path.join(root, name)
            payload = make_payload(path)
            name_bytes = name.encode("utf-8")
            # Шифруем имя файла → получаем случайно выглядящий токен.
            encrypted_name = cipher.encrypt(name_bytes).decode("ascii")
            # Сериализуем метаданные + содержимое в JSON и шифруем целиком.
            payload_bytes = json.dumps(payload).encode("utf-8")
            encrypted_data = cipher.encrypt(payload_bytes)
            # Пишем новый файл полностью, затем перезаписываем оригинал мусором
            # и удаляем его (правило «сначала записать — потом удалить»).
            with open(os.path.join(root, encrypted_name + ".enc"), "xb") as file:
                file.write(encrypted_data)
            secure_delete(path)
            count += 1
    return count


def decrypt_folder(folder, key):
    """Расшифровывает каждый .enc-файл: имя, содержимое и метаданные.

    Это обратная операция к encrypt_folder.
    """
    cipher = Fernet(key)
    count = 0  # сколько файлов расшифровано
    for root, dirs, files in os.walk(folder):
        dirs[:] = [name for name in dirs if visible_directory(name)]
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
            if not name.endswith(".enc"):
                continue
            # Имя файла (без .enc) — это зашифрованное настоящее имя.
            token = name[:-4]
            try:
                token_bytes = token.encode("ascii")
                # Расшифровываем имя → получаем настоящее имя файла.
                original_name = cipher.decrypt(token_bytes).decode("utf-8")
            except (InvalidToken, UnicodeError):
                # Имя не расшифровалось — это «чужой» .enc-файл (например,
                # ascii.enc от Tcl), а не наш. Пропускаем его, а не падаем.
                continue
            path = os.path.join(root, name)
            with open(path, "rb") as file:
                data = file.read()
            try:
                payload_bytes = cipher.decrypt(data)
            except InvalidToken:
                # Содержимое не расшифровалось — файл повреждён или пароль неверный.
                raise ValueError(f"Wrong password or corrupted file: {name}")
            try:
                payload = json.loads(payload_bytes.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                # Файл в старом формате (просто содержимое, без метаданных).
                raise ValueError(f"Unsupported file format (old version?): {name}")
            restore_payload(root, original_name, payload)
            os.remove(path)
            count += 1
    return count


def encrypt(password):
    """Шифрует папку программы за паролем.

    Возвращает пару (успех, сообщение), где успех — True или False.
    Это точка входа, которую вызывает frontend.py.
    """
    folder = app_dir()
    try:
        salt = get_salt(folder)
        raw_key = derive_key(password, salt)
        marker_path = os.path.join(folder, MARKER_FILE)
        if os.path.exists(marker_path):
            # Маркер уже есть → сначала проверяем пароль, потом шифруем.
            if not check_marker(folder, raw_key):
                return False, "Wrong password."
        else:
            # Маркера нет → это первое шифрование: создаём маркер.
            write_marker(folder, raw_key)
        key = fernet_key(raw_key)
        count = encrypt_folder(folder, key)
        return True, f"Encrypted files: {count}"
    except Exception as e:
        return False, f"Error: {e}"


def decrypt(password):
    """Расшифровывает папку программы за паролем.

    Возвращает пару (успех, сообщение), где успех — True или False.
    """
    folder = app_dir()
    try:
        salt_path = os.path.join(folder, SALT_FILE)
        if not os.path.exists(salt_path):
            return False, "Salt file not found."
        marker_path = os.path.join(folder, MARKER_FILE)
        if not os.path.exists(marker_path):
            return False, "Marker file not found. Cannot verify password."
        salt = get_salt(folder)
        raw_key = derive_key(password, salt)
        if not check_marker(folder, raw_key):
            return False, "Wrong password."
        key = fernet_key(raw_key)
        count = decrypt_folder(folder, key)
        return True, f"Decrypted files: {count}"
    except Exception as e:
        return False, f"Error: {e}"


def has_encrypted_files():
    """Возвращает True, если в папке ещё есть зашифрованные .enc-файлы."""
    folder = app_dir()
    for root, dirs, files in os.walk(folder):
        dirs[:] = [name for name in dirs if visible_directory(name)]
        if any(name.endswith(DIRECTORY_SUFFIX) for name in dirs):
            return True
        for name in files:
            if name.endswith(".enc"):
                return True
    return False


def _has_files_encrypted_with_key(folder, key):
    """Check for FlashLock entries without treating foreign ``.enc`` files as ours."""
    cipher = Fernet(key)
    for root, dirs, files in os.walk(folder):
        dirs[:] = [name for name in dirs if visible_directory(name)]
        for name in dirs:
            if decode_directory_name(cipher, name) is not None:
                return True
        for name in files:
            if not name.endswith(".enc"):
                continue
            token = name[:-4]
            try:
                cipher.decrypt(token.encode("ascii")).decode("utf-8")
            except (InvalidToken, UnicodeError):
                continue
            return True
    return False


def change_password(current_password, new_password):
    """Change the password after decryption, without touching user files."""
    folder = app_dir()
    temporary_path = None
    try:
        salt_path = os.path.join(folder, SALT_FILE)
        marker_path = os.path.join(folder, MARKER_FILE)
        if not os.path.exists(salt_path) or not os.path.exists(marker_path):
            return False, "No password set yet, or password metadata is missing."
        with open(salt_path, "rb") as file:
            salt = file.read()
        old_key = derive_key(current_password, salt)
        if not check_marker(folder, old_key):
            return False, "Wrong current password."
        if len(new_password) < 8:
            return False, "Use at least 8 characters for the new password."
        if current_password == new_password:
            return False, "Choose a password different from the current password."
        if _has_files_encrypted_with_key(folder, fernet_key(old_key)):
            return False, "Decrypt your files first — some files are still encrypted."
        new_key = derive_key(new_password, salt)
        # Keep the existing marker until the replacement has been fully written.
        with tempfile.NamedTemporaryFile(mode="wb", dir=folder,
                                         prefix=".flashlock_change_", delete=False) as file:
            temporary_path = file.name
            file.write(make_marker(new_key))
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary_path, marker_path)
        temporary_path = None
        return True, "Password changed. Your files remain decrypted."
    except Exception as e:
        return False, f"Error: {e}"
    finally:
        if temporary_path is not None:
            try:
                os.remove(temporary_path)
            except OSError:
                pass


def reset_password():
    """Сбрасывает пароль: удаляет маркер и соль (пароль становится «нулевым»).

    Отказывает, если в папке ещё есть зашифрованные файлы — сначала их
    нужно расшифровать, иначе они станут нечитаемыми навсегда.
    Возвращает пару (успех, сообщение).
    """
    folder = app_dir()
    try:
        if has_encrypted_files():
            return False, "Decrypt your files first — some files are still encrypted."
        marker_path = os.path.join(folder, MARKER_FILE)
        if os.path.exists(marker_path):
            os.remove(marker_path)
        salt_path = os.path.join(folder, SALT_FILE)
        if os.path.exists(salt_path):
            os.remove(salt_path)
        return True, "Password reset."
    except Exception as e:
        return False, f"Error: {e}"
