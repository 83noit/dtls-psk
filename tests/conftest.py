"""Shared test helpers: a free UDP port, and skips for hosts without OpenSSL 3."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys

import pytest


def free_udp_port() -> int:
    """Return a currently unused UDP port (tests run in parallel must not collide)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def _libssl_problem() -> str | None:
    """Say why libssl cannot be used here, or None if it can.

    Probed in a child process: a library that is not what it claims can take
    the interpreter down instead of raising (the macOS system libssl did,
    before the package learned to refuse it by its path).
    """
    probe = subprocess.run(
        [sys.executable, "-c", "from dtls_psk import load_libssl; load_libssl()"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode == 0:
        return None
    lines = probe.stderr.strip().splitlines()
    detail = lines[-1] if lines else f"exit status {probe.returncode}"
    return f"no usable OpenSSL 3 libssl: {detail}"


def _client_problem() -> str | None:
    """Say why the `openssl` binary cannot be the DTLS test client, or None if it can."""
    path = shutil.which("openssl")
    if path is None:
        return "no `openssl` binary on PATH (the tests use `openssl s_client` as the DTLS client)"
    version = subprocess.run(
        [path, "version"], capture_output=True, text=True, check=False
    ).stdout.strip()
    name, _, number = version.partition(" ")
    if name != "OpenSSL" or not number[:1].isdigit() or int(number.split(".")[0]) < 3:
        return f"`openssl` on PATH is {version or 'unusable'}, not OpenSSL 3 or later"
    return None


_LIBSSL_PROBLEM = _libssl_problem()
_CLIENT_PROBLEM = _client_problem()

# CI sets this: there, a host without OpenSSL 3 must fail the run, not skip most of it.
if os.environ.get("DTLS_PSK_REQUIRE_OPENSSL") and (_LIBSSL_PROBLEM or _CLIENT_PROBLEM):
    raise pytest.UsageError(
        f"DTLS_PSK_REQUIRE_OPENSSL is set, but: {_LIBSSL_PROBLEM or _CLIENT_PROBLEM}"
    )

# Tests that load libssl in this process (anything that builds a server).
requires_libssl = pytest.mark.skipif(_LIBSSL_PROBLEM is not None, reason=_LIBSSL_PROBLEM or "")

# Tests that also connect with `openssl s_client`.
requires_dtls_client = pytest.mark.skipif(
    _LIBSSL_PROBLEM is not None or _CLIENT_PROBLEM is not None,
    reason=_LIBSSL_PROBLEM or _CLIENT_PROBLEM or "",
)
