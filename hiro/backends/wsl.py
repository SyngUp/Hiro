"""Thin bridge to a WSL distribution: path translation and process runs."""

from __future__ import annotations

import subprocess
import threading
from pathlib import Path


class WslRunner:
    """Helper for running commands and translating paths inside a WSL distribution."""

    def __init__(self, distro: str = 'Ubuntu-25.04', wsl_exe: str = 'wsl.exe') -> None:
        self.distro = distro
        self.wsl_exe = wsl_exe

    def exists(self) -> bool:
        """Return ``True`` if the configured WSL distribution responds to a probe."""
        try:
            probe = subprocess.run([self.wsl_exe, '-d', self.distro, '--', 'true'],
                                   capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return False
        return probe.returncode == 0

    def to_wsl_path(self, path) -> str:
        """Convert a Windows path to its ``/mnt/<drive>/...`` WSL equivalent."""
        text = str(path)
        if text.startswith('/'):
            return text
        normalised = text.replace('\\', '/')
        if len(normalised) > 1 and normalised[1] == ':':
            drive = normalised[0].lower()
            return '/mnt/' + drive + normalised[2:]
        return normalised

    def run(self, argv, *, stdin_text: str | None = None,
            stdin_supplier=None, timeout: float = 180.0, cwd: str | None = None):
        """Execute ``argv`` inside WSL, optionally feeding stdin from ``stdin_text`` or ``stdin_supplier``."""
        command = [self.wsl_exe, '-d', self.distro]
        if cwd:
            command += ['--cd', str(cwd)]
        command += ['--'] + [str(item) for item in argv]
        if stdin_supplier is None:
            return subprocess.run(command, input=stdin_text, capture_output=True,
                                  text=True, timeout=timeout)
        return self._run_with_supplier(command, stdin_supplier, timeout)

    def _run_with_supplier(self, command, supplier, timeout: float):
        # The child triggers the verification SMS and then blocks on stdin, so
        # the code can only be produced after it has started: feed it in a
        # side thread while the main thread drains the pipes.
        process = subprocess.Popen(command, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True)
        chunks: dict[str, list[str]] = {'out': [], 'err': []}

        def pump(name, stream) -> None:
            chunks[name].append(stream.read() if stream else '')

        readers = [threading.Thread(target=pump, args=('out', process.stdout)),
                   threading.Thread(target=pump, args=('err', process.stderr))]
        for thread in readers:
            thread.daemon = True
            thread.start()

        def feed() -> None:
            stdin = process.stdin
            try:
                code = supplier()
                if code and stdin is not None:
                    stdin.write(str(code) + '\n')
                    stdin.flush()
            except Exception:  # noqa: BLE001 - a failed supplier must not hang the child
                pass
            finally:
                if stdin is not None:
                    try:
                        stdin.close()
                    except Exception:  # noqa: BLE001
                        pass

        writer = threading.Thread(target=feed)
        writer.daemon = True
        writer.start()
        try:
            process.wait(timeout=timeout)
        finally:
            for thread in readers:
                thread.join(timeout=30)
        return subprocess.CompletedProcess(command, process.returncode,
                                           ''.join(chunks['out']),
                                           ''.join(chunks['err']))