"""Tests for the DTLS-PSK server."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import inspect
import socket
import subprocess
import threading
import time

import pytest

import dtls_psk
from conftest import free_udp_port, requires_dtls_client, requires_libssl
from dtls_psk import DTLSPSKServer, _openssl

TEST_PSK_IDENTITY = "test-user-abc123"
TEST_PSK_KEY = bytes.fromhex("deadbeefcafebabe1234567890abcdef")


def psk_callback(identity: str) -> bytes | None:
    """Test PSK lookup."""
    if identity == TEST_PSK_IDENTITY:
        return TEST_PSK_KEY
    return None


def _finish(proc: subprocess.Popen) -> None:
    """Stop a client and close its pipes (an unclosed pipe is a ResourceWarning)."""
    proc.terminate()
    proc.wait(timeout=5)
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()


@requires_dtls_client
class TestDTLSPSKServer:
    """Test DTLS server lifecycle and handshake."""

    @pytest.mark.asyncio
    async def test_start_stop(self):
        """Server starts and stops without errors."""
        frames = []
        server = DTLSPSKServer(
            host="127.0.0.1",
            port=free_udp_port(),
            psk_callback=psk_callback,
            frame_callback=frames.append,
        )

        await server.async_start()
        await asyncio.sleep(0.1)
        await server.async_stop()

    @pytest.mark.asyncio
    async def test_stop_is_prompt_while_listening(self):
        """async_stop returns within a few poll intervals and the thread exits."""
        server = DTLSPSKServer(
            host="127.0.0.1",
            port=free_udp_port(),
            psk_callback=psk_callback,
            frame_callback=lambda _f: None,
            read_timeout=30.0,
            poll_interval=0.2,
        )
        await server.async_start()
        await asyncio.sleep(0.3)  # thread is now blocked in DTLSv1_listen
        started = time.monotonic()
        await server.async_stop()
        assert time.monotonic() - started < 2.0
        assert server._thread is not None and not server._thread.is_alive()

    @pytest.mark.asyncio
    async def test_dtls_handshake_and_receive(self):
        """Server completes DTLS handshake and receives data."""
        frames: list[bytes] = []
        frame_event = asyncio.Event()

        def on_frame(data: bytes) -> None:
            frames.append(data)
            if len(frames) >= 3:
                frame_event.set()

        port = free_udp_port()
        server = DTLSPSKServer(
            host="127.0.0.1",
            port=port,
            psk_callback=psk_callback,
            frame_callback=on_frame,
        )

        await server.async_start()

        try:
            # Use openssl s_client as the DTLS client
            proc = subprocess.Popen(
                [
                    "openssl",
                    "s_client",
                    "-dtls",
                    "-psk",
                    TEST_PSK_KEY.hex(),
                    "-psk_identity",
                    TEST_PSK_IDENTITY,
                    "-connect",
                    f"127.0.0.1:{port}",
                    "-quiet",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            # Send test frames
            test_data = b"HueStream" + b"\x02\x00" + b"\x00" * 41 + b"\x00\xff\xff\x00\x00\x00\x00"
            for _ in range(5):
                proc.stdin.write(test_data)
                proc.stdin.flush()
                time.sleep(0.05)

            # Wait for frames to arrive
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(frame_event.wait(), timeout=5.0)

            _finish(proc)

            assert len(frames) >= 1, f"Expected frames but got {len(frames)}"
            assert frames[0].startswith(b"HueStream")

        finally:
            await server.async_stop()

    @pytest.mark.asyncio
    async def test_wrong_psk_rejected(self):
        """Server rejects a client with the wrong PSK."""
        frames = []
        port = free_udp_port()
        server = DTLSPSKServer(
            host="127.0.0.1",
            port=port,
            psk_callback=psk_callback,
            frame_callback=frames.append,
        )

        await server.async_start()

        try:
            proc = subprocess.Popen(
                [
                    "openssl",
                    "s_client",
                    "-dtls",
                    "-psk",
                    "0000000000000000",  # wrong key
                    "-psk_identity",
                    TEST_PSK_IDENTITY,
                    "-connect",
                    f"127.0.0.1:{port}",
                    "-quiet",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            proc.stdin.write(b"hello")
            proc.stdin.flush()

            await asyncio.sleep(1)

            _finish(proc)

            assert len(frames) == 0, "Should not receive frames with wrong PSK"

        finally:
            await server.async_stop()


# ---------------------------------------------------------------------------
# Session control: abort_session, session-end reasons, cipher pinning
# ---------------------------------------------------------------------------

_FRAME = b"HueStream" + b"\x02\x00" + b"\x00" * 41 + b"\x00\xff\xff\x00\x00\x00\x00"


def _client(port: int, quiet: bool = True) -> subprocess.Popen:
    args = [
        "openssl",
        "s_client",
        "-dtls",
        "-psk",
        TEST_PSK_KEY.hex(),
        "-psk_identity",
        TEST_PSK_IDENTITY,
        "-connect",
        f"127.0.0.1:{port}",
    ]
    if quiet:
        args.append("-quiet")
    return subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )


async def _send_until(proc: subprocess.Popen, event: asyncio.Event, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not event.is_set() and time.monotonic() < deadline:
        proc.stdin.write(_FRAME)
        proc.stdin.flush()
        await asyncio.sleep(0.05)
    assert event.is_set(), "no frame reached the server"


@requires_dtls_client
class TestSessionControl:
    @pytest.fixture
    async def server(self):
        frames: list[bytes] = []
        ends: list[str] = []
        got_frame, ended = asyncio.Event(), asyncio.Event()

        def on_frame(data: bytes) -> None:
            frames.append(data)
            got_frame.set()

        def on_end(reason: str) -> None:
            ends.append(reason)
            ended.set()

        port = free_udp_port()
        server = DTLSPSKServer(
            host="127.0.0.1",
            port=port,
            psk_callback=psk_callback,
            frame_callback=on_frame,
            read_timeout=1.0,
            poll_interval=0.1,
            session_end_callback=on_end,
        )
        await server.async_start()
        try:
            yield server, port, got_frame, ended, ends
        finally:
            await server.async_stop()

    @pytest.mark.asyncio
    async def test_abort_ends_session_and_frees_server(self, server):
        server, port, got_frame, ended, ends = server
        first = _client(port)
        try:
            await _send_until(first, got_frame)
            assert server.in_session
            server.abort_session()
            await asyncio.wait_for(ended.wait(), 3)
            assert ends == ["aborted"] and not server.in_session
        finally:
            _finish(first)

        # A second client gets in straight away
        got_frame.clear()
        second = _client(port)
        try:
            await _send_until(second, got_frame)
            assert server.in_session
        finally:
            _finish(second)

    @pytest.mark.asyncio
    async def test_abort_between_sessions_is_a_no_op(self, server):
        server, port, got_frame, _ended, ends = server
        server.abort_session()  # nothing to end
        proc = _client(port)
        try:
            await _send_until(proc, got_frame)
            await asyncio.sleep(0.4)  # several polls: the stale abort must not apply
            assert server.in_session and ends == []
        finally:
            _finish(proc)

    @pytest.mark.asyncio
    async def test_idle_session_reports_idle(self, server):
        server, port, got_frame, ended, ends = server
        proc = _client(port)
        try:
            await _send_until(proc, got_frame)
            await asyncio.wait_for(ended.wait(), 4)  # read_timeout=1 s
            assert ends == ["idle"]
        finally:
            _finish(proc)

    @pytest.mark.asyncio
    async def test_clean_close_reports_closed(self, server):
        server, port, got_frame, ended, ends = server
        proc = _client(port, quiet=False)  # without -quiet, EOF on stdin sends close_notify
        try:
            await _send_until(proc, got_frame)
            proc.stdin.close()
            await asyncio.wait_for(ended.wait(), 4)
            assert ends == ["closed"]
        finally:
            _finish(proc)

    @pytest.mark.asyncio
    async def test_cipher_pinned(self):
        """A client offering only another PSK suite can't complete the handshake."""
        frames: list[bytes] = []
        port = free_udp_port()
        server = DTLSPSKServer(
            host="127.0.0.1",
            port=port,
            psk_callback=psk_callback,
            frame_callback=frames.append,
            read_timeout=1.0,
            poll_interval=0.1,
        )
        await server.async_start()
        try:
            proc = subprocess.Popen(
                [
                    "openssl",
                    "s_client",
                    "-dtls1_2",
                    "-cipher",
                    "PSK-AES256-CBC-SHA",
                    "-psk",
                    TEST_PSK_KEY.hex(),
                    "-psk_identity",
                    TEST_PSK_IDENTITY,
                    "-connect",
                    f"127.0.0.1:{port}",
                    "-quiet",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for _ in range(10):
                if proc.poll() is not None:
                    break
                proc.stdin.write(_FRAME)
                proc.stdin.flush()
                await asyncio.sleep(0.1)
            _finish(proc)
            assert frames == []
        finally:
            await server.async_stop()


# --- cffi bindings ----------------------------------------------------------


def test_cdef_function_list_parsed() -> None:
    """The declared-function list holds functions only, not typedefs or comments."""
    names = _openssl.DECLARED_FUNCTIONS
    assert "DTLSv1_listen" in names
    assert "ERR_get_error" in names
    assert "psk_server_cb_t" not in names
    assert all(name.isidentifier() and name[0].isupper() for name in names)


@requires_libssl
@pytest.mark.parametrize("name", _openssl.DECLARED_FUNCTIONS)
def test_cdef_function_resolves(name: str) -> None:
    """Every function in the ABI-mode cdef is a real exported symbol of libssl.

    ABI mode never checks the cdef against headers; a declared macro (such as
    SSL_set_mtu) would only fail when first called.
    """
    getattr(_openssl.load_libssl(), name)


def test_missing_libssl_raises_openssl_unavailable(monkeypatch) -> None:
    """A library that cannot be loaded raises a typed error, not a bare OSError."""
    monkeypatch.setattr(_openssl, "_libssl", None)
    monkeypatch.setattr(_openssl, "_find_lib", lambda name: "libnonexistent-ssl.so.3")
    with pytest.raises(_openssl.OpenSSLUnavailable, match="cannot load"):
        _openssl.load_libssl()
    with pytest.raises(_openssl.OpenSSLUnavailable):
        DTLSPSKServer(
            host="127.0.0.1", port=0, psk_callback=psk_callback, frame_callback=lambda f: None
        )


@requires_libssl
def test_libssl_missing_a_function_raises_openssl_unavailable(monkeypatch) -> None:
    """A libssl that lacks a declared function (e.g. LibreSSL) is rejected at load."""
    monkeypatch.setattr(_openssl, "_libssl", None)
    monkeypatch.setattr(
        _openssl, "DECLARED_FUNCTIONS", (*_openssl.DECLARED_FUNCTIONS, "SSL_set_mtu")
    )
    with pytest.raises(_openssl.OpenSSLUnavailable, match="lacks SSL_set_mtu"):
        _openssl.load_libssl()


# --- the public interface ---------------------------------------------------
#
# What callers may rely on, whatever runs underneath: these tests must keep
# holding if the internals are replaced.


def test_public_names() -> None:
    """The package exports the server, its exception and the libssl check, nothing else."""
    assert sorted(dtls_psk.__all__) == ["DTLSPSKServer", "OpenSSLUnavailable", "load_libssl"]
    assert dtls_psk.OpenSSLUnavailable is _openssl.OpenSSLUnavailable
    assert issubclass(dtls_psk.OpenSSLUnavailable, RuntimeError)
    public = sorted(name for name in vars(DTLSPSKServer) if not name.startswith("_"))
    assert public == ["abort_session", "async_start", "async_stop", "in_session"]


def test_constructor_signature() -> None:
    """Only host and port are positional; there is no loop parameter."""
    params = inspect.signature(DTLSPSKServer).parameters
    assert list(params) == [
        "host",
        "port",
        "psk_callback",
        "frame_callback",
        "read_timeout",
        "poll_interval",
        "cipher_list",
        "session_end_callback",
    ]
    for name, param in params.items():
        expected = (
            inspect.Parameter.POSITIONAL_OR_KEYWORD
            if name in ("host", "port")
            else inspect.Parameter.KEYWORD_ONLY
        )
        assert param.kind is expected, name
    assert params["cipher_list"].default == "PSK-AES128-GCM-SHA256"
    assert params["session_end_callback"].default is None


@requires_libssl
def test_constructor_rejects_positional_callbacks_and_loop() -> None:
    with pytest.raises(TypeError):
        DTLSPSKServer("127.0.0.1", 0, psk_callback, lambda _f: None)  # type: ignore[misc]
    with pytest.raises(TypeError):
        DTLSPSKServer(
            "127.0.0.1",
            0,
            psk_callback=psk_callback,
            frame_callback=lambda _f: None,
            loop=None,  # type: ignore[call-arg]
        )


@requires_libssl
class TestStartErrors:
    """async_start() itself reports a port it cannot bind."""

    async def test_port_in_use_raises_oserror(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
            holder.bind(("127.0.0.1", 0))
            port = holder.getsockname()[1]
            server = DTLSPSKServer(
                "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
            )
            with pytest.raises(OSError, match="in use") as excinfo:
                await server.async_start()
            assert excinfo.value.errno == errno.EADDRINUSE
            assert not server.in_session
            await server.async_stop()  # safe after a failed start

        # The port is free again: the same server can now start.
        await server.async_start()
        await server.async_stop()

    async def test_address_not_on_this_host_raises_oserror(self):
        server = DTLSPSKServer(
            "192.0.2.1",  # TEST-NET-1, never a local address
            free_udp_port(),
            psk_callback=psk_callback,
            frame_callback=lambda _f: None,
        )
        with pytest.raises(OSError) as excinfo:  # noqa: PT011 - the errno is checked below
            await server.async_start()
        assert excinfo.value.errno == errno.EADDRNOTAVAIL
        await server.async_stop()

    async def test_bad_cipher_list_raises_and_releases_the_port(self):
        port = free_udp_port()
        server = DTLSPSKServer(
            "127.0.0.1",
            port,
            psk_callback=psk_callback,
            frame_callback=lambda _f: None,
            cipher_list="NO-SUCH-CIPHER",
        )
        with pytest.raises(RuntimeError, match="SSL_CTX_set_cipher_list"):
            await server.async_start()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", port))  # not held by the failed server

    async def test_start_twice_and_restart(self):
        server = DTLSPSKServer(
            "127.0.0.1",
            free_udp_port(),
            psk_callback=psk_callback,
            frame_callback=lambda _f: None,
            poll_interval=0.1,
        )
        await server.async_start()
        await server.async_start()  # already running: a no-op
        await server.async_stop()
        await server.async_start()
        await server.async_stop()
        await server.async_stop()  # already stopped: a no-op

    async def test_stop_without_start(self):
        server = DTLSPSKServer(
            "127.0.0.1", free_udp_port(), psk_callback=psk_callback, frame_callback=lambda _f: None
        )
        await server.async_stop()


@requires_dtls_client
class TestCallbackDelivery:
    async def test_callbacks_run_on_the_loop_that_started_the_server(self):
        """frame_callback and session_end_callback are called on the event loop."""
        loop = asyncio.get_running_loop()
        loop_thread = threading.get_ident()
        seen: list[tuple[str, asyncio.AbstractEventLoop | None, int]] = []
        identities: list[str] = []
        got_frame, ended = asyncio.Event(), asyncio.Event()

        def where() -> tuple[asyncio.AbstractEventLoop | None, int]:
            try:
                running: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            return running, threading.get_ident()

        def on_frame(_data: bytes) -> None:
            seen.append(("frame", *where()))
            got_frame.set()  # asyncio.Event is only safe on its loop

        def on_end(reason: str) -> None:
            seen.append((reason, *where()))
            ended.set()

        def lookup(identity: str) -> bytes | None:
            # Synchronous, and possibly off the loop: touch nothing loop-bound here.
            identities.append(identity)
            return psk_callback(identity)

        port = free_udp_port()
        server = DTLSPSKServer(
            "127.0.0.1",
            port,
            psk_callback=lookup,
            frame_callback=on_frame,
            poll_interval=0.1,
            session_end_callback=on_end,
        )
        await server.async_start()
        proc = _client(port)
        try:
            await _send_until(proc, got_frame)
            server.abort_session()
            await asyncio.wait_for(ended.wait(), 3)
        finally:
            _finish(proc)
            await server.async_stop()

        assert identities == [TEST_PSK_IDENTITY]
        assert {kind for kind, _, _ in seen} == {"frame", "aborted"}
        assert all(running is loop and thread == loop_thread for _, running, thread in seen)

    async def test_stop_during_a_session_does_not_report_an_end(self):
        """A session cut short by async_stop() gets no session_end_callback."""
        ends: list[str] = []
        got_frame = asyncio.Event()
        port = free_udp_port()
        server = DTLSPSKServer(
            "127.0.0.1",
            port,
            psk_callback=psk_callback,
            frame_callback=lambda _f: got_frame.set(),
            poll_interval=0.1,
            session_end_callback=ends.append,
        )
        await server.async_start()
        proc = _client(port)
        try:
            await _send_until(proc, got_frame)
            assert server.in_session
        finally:
            await server.async_stop()
            _finish(proc)
        await asyncio.sleep(0.1)  # let anything scheduled on the loop run
        assert ends == []
        assert not server.in_session
