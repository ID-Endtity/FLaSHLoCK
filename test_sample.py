"""Prepare and verify a disposable folder for manual FlashLock testing."""

import argparse
import inspect
import math
import os
from pathlib import Path
import shlex
import stat
import sys
import tempfile

VALUE = "sample data for encryption testing"
FILES = {
    Path("notes.txt"): VALUE + "\n",
    Path("Документы") / "пример.txt": "Проверка содержимого и имени файла.\n",
}
EMPTY_FOLDER = Path("Документы") / "Пустая папка"
MATH_FILE = Path("Документы") / "math_sample.py"
SAMPLE_MTIME = 1_700_000_000
SAMPLE_MODE = 0o750


def get_value():
    """Return the sample text used by FlashLock tests."""
    return VALUE


def circle_area(radius):
    """Return the area of a circle with the given radius."""
    return math.pi * radius ** 2


def main():
    """Create test data or verify that the original files were restored."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path, metavar="FOLDER",
                        help="verify the folder after decryption")
    args = parser.parse_args()
    math_source = (
        "import math\n\n\n"
        + inspect.getsource(circle_area)
        + '\n\nif __name__ == "__main__":\n    print(circle_area(5))\n'
    )
    samples = {**FILES, MATH_FILE: math_source}
    if args.check is not None:
        for relative_path, expected in samples.items():
            path = args.check / relative_path
            if not path.is_file() or path.read_text(encoding="utf-8") != expected:
                print(f"Missing or changed file: {path}", file=sys.stderr)
                return 1
        if not (args.check / EMPTY_FOLDER).is_dir():
            print("The empty folder was not restored.", file=sys.stderr)
            return 1
        if any(args.check.rglob("*.enc")):
            print("Encrypted entries are still present.", file=sys.stderr)
            return 1
        math_stat = (args.check / MATH_FILE).stat()
        if math_stat.st_mtime != SAMPLE_MTIME:
            print("The Python sample modification time changed.", file=sys.stderr)
            return 1
        if os.name == "posix" and stat.S_IMODE(math_stat.st_mode) != SAMPLE_MODE:
            print("The Python sample permissions changed.", file=sys.stderr)
            return 1
        metadata = "modification time and permissions" if os.name == "posix" else "modification time"
        print(f"OK: file names, contents, empty folder, and {metadata} match.")
        return 0

    folder = Path(tempfile.mkdtemp(prefix="FlashLock demo "))
    (folder / EMPTY_FOLDER).mkdir(parents=True)
    for relative_path, content in samples.items():
        (folder / relative_path).write_text(content, encoding="utf-8")
    math_path = folder / MATH_FILE
    os.utime(math_path, (SAMPLE_MTIME, SAMPLE_MTIME))
    if os.name == "posix":
        math_path.chmod(SAMPLE_MODE)

    script = Path(__file__).resolve()
    cli = script.with_name("flashlock_cli.py")
    print(f"Test folder: {folder}")
    print("Choose a test password of at least eight characters.")
    print("Run these commands in order, using the same password:")
    for command in ("encrypt", "status", "decrypt"):
        print(shlex.join([sys.executable, str(cli), command, "-d", str(folder)]))
    print(shlex.join([sys.executable, str(script), "--check", str(folder)]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
