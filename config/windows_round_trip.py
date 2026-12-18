"""Exercise the packaged Windows CLI and its console password prompts."""

from pathlib import Path
from tempfile import TemporaryDirectory

from winpty import PtyProcess


def run_command(executable, directory, command, prompts):
    process = PtyProcess.spawn(
        [str(executable), command, "-d", str(directory)]
    )
    output = ""
    try:
        for prompt in prompts:
            while prompt not in output:
                output += process.read()
            process.write("demo-password\r")
            output = ""
        try:
            while True:
                output += process.read()
        except EOFError:
            pass
        if process.exitstatus != 0:
            raise RuntimeError(f"{command} failed: {output}")
    finally:
        process.close(force=True)


if __name__ == "__main__":
    executable = Path("dist/flashlock/flashlock.exe").resolve(strict=True)
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        source = folder / "sample.bin"
        original = bytes(range(256))
        source.write_bytes(original)
        run_command(
            executable,
            folder,
            "encrypt",
            ["Create password", "Confirm password"],
        )
        assert not source.exists() and len(list(folder.glob("*.enc"))) == 1
        run_command(executable, folder, "decrypt", ["Password:"])
        assert source.read_bytes() == original and not list(
            folder.glob("*.enc")
        )
