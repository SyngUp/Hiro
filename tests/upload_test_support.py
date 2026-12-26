"""Isolation helpers for offline upload tests."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch


def isolate_upload_test(testcase: TestCase) -> None:
    """Use an empty working directory and reject real socket connections."""
    original_directory = Path.cwd()
    temporary = tempfile.TemporaryDirectory(prefix="hiro-upload-test-")
    testcase.addCleanup(temporary.cleanup)
    testcase.addCleanup(os.chdir, original_directory)
    for target in (
        "socket.create_connection",
        "socket.socket.connect",
        "socket.socket.connect_ex",
    ):
        blocker = patch(target, side_effect=AssertionError("live network forbidden"))
        blocker.start()
        testcase.addCleanup(blocker.stop)
    os.chdir(temporary.name)
