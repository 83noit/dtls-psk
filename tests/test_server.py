"""Tests for the DTLS-PSK server."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import inspect
import itertools
import logging
import socket
import struct
import subprocess
import sys
import threading
import time

import pytest

import dtls_psk
from conftest import free_udp_port, requires_dtls_client, requires_libssl
from dtls_psk import DTLSPSKServer, _openssl
from dtls_psk import server as server_module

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


def _client(port: int, quiet: bool = True, extra: list[str] | None = None) -> subprocess.Popen:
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
    args.extend(extra or [])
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


# --- stopping: who releases the socket and the OpenSSL state ----------------


@requires_libssl
async def test_stop_releases_the_socket_and_context_after_the_thread_exits():
    server = DTLSPSKServer(
        "127.0.0.1",
        free_udp_port(),
        psk_callback=psk_callback,
        frame_callback=lambda _f: None,
        poll_interval=0.1,
    )
    await server.async_start()
    run, thread = server._run, server._thread
    assert run is not None
    assert thread is not None
    assert run.sock.fileno() != -1

    await server.async_stop()

    assert not thread.is_alive()
    assert run.sock.fileno() == -1
    assert run.ctx == _openssl.ffi.NULL


@requires_dtls_client
async def test_slow_stop_releases_nothing_while_the_thread_runs(caplog, monkeypatch):
    """If the thread outlives async_stop(), its socket and SSL_CTX stay valid until it exits."""
    monkeypatch.setattr(server_module, "_STOP_WAIT", 0.3)
    entered, release = threading.Event(), threading.Event()

    def slow_lookup(identity: str) -> bytes | None:
        entered.set()
        release.wait(10)  # holds the thread inside the handshake
        return psk_callback(identity)

    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=slow_lookup,
        frame_callback=lambda _f: None,
        poll_interval=0.05,
    )
    await server.async_start()
    run, thread = server._run, server._thread
    assert run is not None
    assert thread is not None
    proc = _client(port)
    try:
        assert await asyncio.to_thread(entered.wait, 5), "the handshake never reached the lookup"

        started = time.monotonic()
        await server.async_stop()  # gives up waiting after a few poll intervals
        assert time.monotonic() - started < 2.0

        assert thread.is_alive()
        assert run.sock.fileno() != -1, "socket closed under a running thread"
        assert run.ctx != _openssl.ffi.NULL, "SSL_CTX freed under a running thread"
        assert "did not exit in time" in caplog.text
        assert not server.in_session

        # Until the thread lets go of the port, starting again fails cleanly.
        with pytest.raises(OSError, match="in use"):
            await server.async_start()
    finally:
        release.set()
        await asyncio.to_thread(thread.join, 5)
        _finish(proc)

    # The thread released everything itself on its way out.
    assert not thread.is_alive()
    assert run.sock.fileno() == -1
    assert run.ctx == _openssl.ffi.NULL

    # And the server can be started again on the same port.
    await server.async_start()
    await server.async_stop()


# --- the port is held exclusively --------------------------------------------


@requires_libssl
async def test_second_server_on_the_same_port_raises():
    """Two servers cannot share a port: the second start fails instead of going deaf."""
    port = free_udp_port()

    def make() -> DTLSPSKServer:
        return DTLSPSKServer(
            "127.0.0.1",
            port,
            psk_callback=psk_callback,
            frame_callback=lambda _f: None,
            poll_interval=0.05,
        )

    first, second = make(), make()
    await first.async_start()
    try:
        with pytest.raises(OSError, match="in use") as excinfo:
            await second.async_start()
        assert excinfo.value.errno == errno.EADDRINUSE
    finally:
        await first.async_stop()
        await second.async_stop()


@requires_libssl
async def test_port_held_with_reuseaddr_still_raises():
    """A holder that set SO_REUSEADDR does not let the server in either."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(("127.0.0.1", 0))
        server = DTLSPSKServer(
            "127.0.0.1",
            holder.getsockname()[1],
            psk_callback=psk_callback,
            frame_callback=lambda _f: None,
        )
        with pytest.raises(OSError, match="in use"):
            await server.async_start()


@requires_libssl
async def test_immediate_restart_on_the_same_port():
    """Stop then start again at once, several times: UDP leaves nothing to wait out."""
    server = DTLSPSKServer(
        "127.0.0.1",
        free_udp_port(),
        psk_callback=psk_callback,
        frame_callback=lambda _f: None,
        poll_interval=0.05,
    )
    for _ in range(5):
        await server.async_start()
        await server.async_stop()


@requires_dtls_client
async def test_restarted_server_serves_a_client():
    got_frame = asyncio.Event()
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        poll_interval=0.05,
    )
    await server.async_start()
    await server.async_stop()
    await server.async_start()
    proc = _client(port)
    try:
        await _send_until(proc, got_frame)
    finally:
        _finish(proc)
        await server.async_stop()


# --- the handshake cookie is bound to the client's address ------------------

_PEER_A = socket.inet_aton("192.0.2.10") + struct.pack("!H", 40000)
_PEER_B = socket.inet_aton("192.0.2.11") + struct.pack("!H", 40000)
_PEER_A_OTHER_PORT = socket.inet_aton("192.0.2.10") + struct.pack("!H", 40001)


def test_cookie_differs_per_peer() -> None:
    cookie = server_module._make_cookie(_PEER_A)
    assert len(cookie) == server_module._COOKIE_LEN
    assert cookie == server_module._make_cookie(_PEER_A)  # stable for one peer
    assert cookie != server_module._make_cookie(_PEER_B)
    assert cookie != server_module._make_cookie(_PEER_A_OTHER_PORT)


def test_cookie_from_one_address_fails_for_another() -> None:
    cookie = server_module._make_cookie(_PEER_A)
    assert server_module._cookie_matches(_PEER_A, cookie)
    assert not server_module._cookie_matches(_PEER_B, cookie)
    assert not server_module._cookie_matches(_PEER_A_OTHER_PORT, cookie)
    assert not server_module._cookie_matches(_PEER_A, cookie[:-1])
    assert not server_module._cookie_matches(_PEER_A, b"")


def test_cookie_depends_on_the_process_secret(monkeypatch) -> None:
    cookie = server_module._make_cookie(_PEER_A)
    monkeypatch.setattr(server_module, "_cookie_secret", b"\x00" * 32)
    assert not server_module._cookie_matches(_PEER_A, cookie)


@requires_dtls_client
async def test_cookie_callbacks_see_the_client_address(monkeypatch):
    """In a real handshake, the cookie is made and checked for the client's address and port."""
    peers: list[bytes] = []
    real_make_cookie = server_module._make_cookie

    def recording_make_cookie(peer: bytes) -> bytes:
        peers.append(peer)
        return real_make_cookie(peer)

    monkeypatch.setattr(server_module, "_make_cookie", recording_make_cookie)

    got_frame = asyncio.Event()
    port, client_port = free_udp_port(), free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        poll_interval=0.05,
    )
    await server.async_start()
    proc = _client(port, extra=["-bind", f"127.0.0.1:{client_port}"])
    try:
        await _send_until(proc, got_frame)
    finally:
        _finish(proc)
        await server.async_stop()

    expected = socket.inet_aton("127.0.0.1") + struct.pack("!H", client_port)
    assert len(peers) >= 2  # generated for the first ClientHello, checked on the second
    assert set(peers) == {expected}


# --- the event loop goes away without async_stop() --------------------------


@requires_dtls_client
async def test_closed_loop_stops_delivery_with_one_log_line(caplog):
    """A loop closed under a running server ends the run quietly: one line, not one per frame."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: None,
        poll_interval=0.05,
    )
    await server.async_start()
    run, thread = server._run, server._thread
    assert run is not None
    assert thread is not None

    # Stand in for the application's loop having been closed.
    gone = asyncio.new_event_loop()
    gone.close()
    server._loop = gone

    proc = _client(port)
    try:
        deadline = time.monotonic() + 5
        while thread.is_alive() and time.monotonic() < deadline:
            proc.stdin.write(_FRAME)
            proc.stdin.flush()
            await asyncio.sleep(0.05)
    finally:
        _finish(proc)

    assert not thread.is_alive(), "the server kept running without a loop to deliver to"
    assert run.sock.fileno() == -1  # and it let go of the port
    messages = [record.getMessage() for record in caplog.records]
    assert sum("event loop was closed" in message for message in messages) == 1
    assert not any(record.levelname == "ERROR" for record in caplog.records)
    await server.async_stop()


# --- macOS: the system libssl is refused without being loaded ---------------


def test_macos_system_libssl_raises_without_loading_it(monkeypatch) -> None:
    """Loading the macOS system libssl aborts the process, so it is refused by its path."""
    loaded: list[str] = []
    monkeypatch.setattr(_openssl, "_libssl", None)
    monkeypatch.setattr(_openssl.sys, "platform", "darwin")
    monkeypatch.setattr(_openssl, "_find_lib", lambda _name: "/usr/lib/libssl.dylib")
    monkeypatch.setattr(_openssl.ffi, "dlopen", loaded.append)
    with pytest.raises(_openssl.OpenSSLUnavailable, match="LibreSSL"):
        _openssl.load_libssl()
    assert loaded == []


@pytest.mark.parametrize(
    ("platform", "path", "refused"),
    [
        ("darwin", "/usr/lib/libssl.dylib", True),
        ("darwin", "/System/Library/Frameworks/libssl.dylib", True),
        ("darwin", "/opt/openssl/lib/libssl.3.dylib", False),
        ("darwin", "libssl.3.dylib", False),
        ("linux", "libssl.so.3", False),
        ("linux", "/usr/lib/libssl.so.3", False),
    ],
)
def test_only_the_macos_system_library_is_refused(monkeypatch, platform, path, refused) -> None:
    monkeypatch.setattr(_openssl.sys, "platform", platform)
    assert _openssl._is_macos_system_library(path) is refused


# --- datagrams from elsewhere must not hold or misdirect the server ---------
#
# The port is open to anyone who can send to it. Nothing a stranger sends may
# keep a session open, block abort or stop, or attract the server's replies.


class _Junk:
    """Another socket sending junk to the server's port, continuously."""

    def __init__(self, port: int, payload: bytes = b"\x00" * 20, interval: float = 0.005) -> None:
        self._target = ("127.0.0.1", port)
        self._payload = payload
        self._interval = interval
        self._halt = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.setblocking(False)
        self._thread = threading.Thread(target=self._flood, daemon=True)
        self.sent = 0

    def _flood(self) -> None:
        while not self._halt.is_set():
            with contextlib.suppress(OSError):
                self._sock.sendto(self._payload, self._target)
                self.sent += 1
            time.sleep(self._interval)

    def received(self) -> list[bytes]:
        """Everything the server sent to this socket so far."""
        got = []
        with contextlib.suppress(OSError):
            while True:
                got.append(self._sock.recv(4096))
        return got

    def __enter__(self) -> _Junk:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._halt.set()
        self._thread.join(5)
        self._sock.close()


def _raw_client_hello(cookie: bytes, seq: int) -> bytes:
    """Build a DTLS 1.2 ClientHello offering PSK-AES128-GCM-SHA256, as one datagram."""
    body = (
        b"\xfe\xfd"  # client_version: DTLS 1.2
        + bytes(32)  # random
        + b"\x00"  # no session id
        + bytes([len(cookie)])
        + cookie
        + b"\x00\x02\x00\xa8"  # one suite: TLS_PSK_WITH_AES_128_GCM_SHA256
        + b"\x01\x00"  # no compression
    )
    size = len(body).to_bytes(3, "big")
    handshake = b"\x01" + size + seq.to_bytes(2, "big") + bytes(3) + size + body
    record_header = b"\x16\xfe\xfd" + bytes(2) + seq.to_bytes(6, "big")
    return record_header + len(handshake).to_bytes(2, "big") + handshake


def _handshake_type(datagram: bytes) -> int:
    """Return the type of the first handshake message in a datagram (2 = ServerHello)."""
    assert datagram[0] == 0x16, "not a handshake record"
    return datagram[13]


def _raw_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3)
    return sock


async def _raw_cookie(sock: socket.socket, port: int) -> bytes:
    """Send a first ClientHello and return the cookie from the HelloVerifyRequest."""
    sock.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
    reply = await asyncio.to_thread(sock.recv, 4096)
    assert _handshake_type(reply) == 3, "expected a HelloVerifyRequest"
    return reply[28 : 28 + reply[27]]


async def _stalled_client(port: int) -> socket.socket:
    """Pass the cookie exchange, receive the ServerHello, then say nothing more."""
    sock = _raw_socket()
    cookie = await _raw_cookie(sock, port)
    sock.sendto(_raw_client_hello(cookie, 1), ("127.0.0.1", port))
    reply = await asyncio.to_thread(sock.recv, 4096)
    assert _handshake_type(reply) == 2, "expected a ServerHello"
    return sock


@requires_dtls_client
class TestJunkDatagrams:
    @pytest.fixture
    async def session(self):
        """A server with one client in session; the idle timeout is short."""
        ends: list[str] = []
        got_frame, ended = asyncio.Event(), asyncio.Event()

        def on_end(reason: str) -> None:
            ends.append(reason)
            ended.set()

        port = free_udp_port()
        server = DTLSPSKServer(
            "127.0.0.1",
            port,
            psk_callback=psk_callback,
            frame_callback=lambda _f: got_frame.set(),
            read_timeout=0.6,
            poll_interval=0.2,
            session_end_callback=on_end,
        )
        await server.async_start()
        proc = _client(port)
        try:
            await _send_until(proc, got_frame)
            assert server.in_session
            yield server, port, proc, got_frame, ended, ends
        finally:
            _finish(proc)
            await server.async_stop()

    async def test_idle_session_ends_under_junk(self, session):
        _server, port, _proc, _got_frame, ended, ends = session
        with _Junk(port) as junk:
            await asyncio.wait_for(ended.wait(), 3)  # read_timeout is 0.6 s
            assert ends == ["idle"]
            assert junk.sent > 10
            await asyncio.sleep(0.1)
            assert junk.received() == []

    async def test_abort_works_under_junk_and_answers_only_the_client(self, session):
        server, port, proc, got_frame, ended, ends = session
        with _Junk(port) as junk:
            await asyncio.sleep(0.1)
            got_frame.clear()
            await _send_until(proc, got_frame)  # the session is not disturbed
            assert ends == []

            started = time.monotonic()
            server.abort_session()
            await asyncio.wait_for(ended.wait(), 1)
            assert time.monotonic() - started < 0.5
            assert ends == ["aborted"]

            # The close_notify went to the client, which exits on it, not to the stranger.
            assert await asyncio.to_thread(proc.wait, 3) is not None
            assert junk.received() == []

    async def test_stop_works_under_junk(self, session, caplog):
        server, port, _proc, _got_frame, _ended, ends = session
        thread = server._thread
        with _Junk(port) as junk:
            await asyncio.sleep(0.1)
            started = time.monotonic()
            await server.async_stop()
            assert time.monotonic() - started < 0.5
            assert not thread.is_alive()
            assert "did not exit in time" not in caplog.text
            assert ends == []
            await asyncio.sleep(0.1)
            assert junk.received() == []

    async def test_junk_shaped_like_dtls_records_changes_nothing(self, session):
        """Records that look like application data, but do not authenticate, are no activity."""
        _server, port, _proc, _got_frame, ended, ends = session
        fake = b"\x17\xfe\xfd\x00\x01" + bytes(6) + b"\x00\x20" + bytes(32)
        with _Junk(port, payload=fake):
            await asyncio.wait_for(ended.wait(), 3)
            assert ends == ["idle"]


@requires_libssl
async def test_stop_works_under_junk_while_listening(caplog):
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    thread = server._thread
    with _Junk(port):
        await asyncio.sleep(0.2)
        started = time.monotonic()
        await server.async_stop()
        assert time.monotonic() - started < 0.5
    assert not thread.is_alive()
    assert "did not exit in time" not in caplog.text


@requires_dtls_client
async def test_client_connects_and_streams_under_junk():
    """Cookie exchange, handshake and session all work while a stranger floods the port."""
    ends: list[str] = []
    got_frame = asyncio.Event()
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        session_end_callback=ends.append,
    )
    await server.async_start()
    try:
        with _Junk(port, interval=0.001) as junk:
            await asyncio.sleep(0.05)
            proc = _client(port)
            try:
                for _ in range(3):
                    got_frame.clear()
                    await _send_until(proc, got_frame)
                assert server.in_session
                assert ends == []
                assert junk.received() == []
            finally:
                _finish(proc)
    finally:
        await server.async_stop()


@requires_libssl
async def test_stop_works_during_a_stalled_handshake_under_junk(caplog):
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: None,
        read_timeout=30.0,
    )
    await server.async_start()
    thread = server._thread
    stalled = await _stalled_client(port)
    try:
        with _Junk(port) as junk:
            await asyncio.sleep(0.2)
            assert not server.in_session
            started = time.monotonic()
            await server.async_stop()
            assert time.monotonic() - started < 0.5
            assert not thread.is_alive()
            assert "did not exit in time" not in caplog.text
            assert junk.received() == []
    finally:
        stalled.close()


@requires_dtls_client
async def test_second_client_is_ignored_during_a_session_and_served_after():
    ends: list[str] = []
    got_frame, ended = asyncio.Event(), asyncio.Event()

    def on_end(reason: str) -> None:
        ends.append(reason)
        ended.set()

    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        read_timeout=30.0,
        session_end_callback=on_end,
    )
    await server.async_start()
    first = _client(port)
    second = None
    try:
        await _send_until(first, got_frame)

        # A second client turns up: its ClientHello gets no answer...
        probe = _raw_socket()
        probe.settimeout(0.3)
        try:
            probe.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
            with pytest.raises(TimeoutError):
                await asyncio.to_thread(probe.recv, 4096)
        finally:
            probe.close()
        second = _client(port)
        await asyncio.sleep(0.3)

        # ...and the first one's session carries on.
        got_frame.clear()
        await _send_until(first, got_frame)
        assert server.in_session
        assert ends == []

        # Once the session is over, the second client's retry gets in.
        server.abort_session()
        await asyncio.wait_for(ended.wait(), 1)
        _finish(first)
        deadline = time.monotonic() + 10  # s_client retries after 1 s, then 2 s, 4 s
        while not server.in_session and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        assert server.in_session, "the second client never got in"
        got_frame.clear()
        await _send_until(second, got_frame)
        assert ends == ["aborted"]
    finally:
        _finish(first)
        if second is not None:
            _finish(second)
        await server.async_stop()


@requires_libssl
async def test_cookie_from_another_address_starts_no_handshake():
    """A ClientHello carrying another client's cookie is answered with a fresh cookie only."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    honest, thief = _raw_socket(), _raw_socket()
    try:
        cookie = await _raw_cookie(honest, port)
        thief.sendto(_raw_client_hello(cookie, 1), ("127.0.0.1", port))
        reply = await asyncio.to_thread(thief.recv, 4096)
        assert _handshake_type(reply) == 3  # a HelloVerifyRequest, not a ServerHello
        assert reply[28 : 28 + reply[27]] != cookie

        # The same cookie from the address it was issued to does start the handshake.
        honest.sendto(_raw_client_hello(cookie, 1), ("127.0.0.1", port))
        reply = await asyncio.to_thread(honest.recv, 4096)
        assert _handshake_type(reply) == 2
    finally:
        honest.close()
        thief.close()
        await server.async_stop()


# --- poll_interval is only a hint; deadlines are exact -----------------------


@requires_libssl
@pytest.mark.parametrize("poll_interval", [0, -1, 1e-9, float("nan"), float("inf"), 1000, "soon"])
async def test_any_poll_interval_gives_a_stoppable_server(poll_interval, caplog):
    server = DTLSPSKServer(
        "127.0.0.1",
        free_udp_port(),
        psk_callback=psk_callback,
        frame_callback=lambda _f: None,
        poll_interval=poll_interval,
    )
    await server.async_start()
    thread = server._thread
    await asyncio.sleep(0.05)
    started = time.monotonic()
    await server.async_stop()
    assert time.monotonic() - started < 0.5
    assert not thread.is_alive()
    assert "did not exit in time" not in caplog.text


@requires_dtls_client
async def test_read_timeout_shorter_than_poll_interval_is_honoured():
    ends: list[str] = []
    got_frame, ended = asyncio.Event(), asyncio.Event()

    def on_end(reason: str) -> None:
        ends.append(reason)
        ended.set()

    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        read_timeout=0.3,
        poll_interval=5.0,
        session_end_callback=on_end,
    )
    await server.async_start()
    proc = _client(port)
    try:
        await _send_until(proc, got_frame)
        started = time.monotonic()
        await asyncio.wait_for(ended.wait(), 2)
        assert time.monotonic() - started < 1.0
        assert ends == ["idle"]
    finally:
        _finish(proc)
        await server.async_stop()


# --- a failed handshake is an expected event ---------------------------------


def _client_with(port: int, key: str, identity: str | None, extra: list[str] | None = None):
    args = ["openssl", "s_client", "-dtls", "-psk", key, "-connect", f"127.0.0.1:{port}", "-quiet"]
    if identity is not None:
        args += ["-psk_identity", identity]
    return subprocess.Popen(
        args + (extra or []),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _warnings_and_errors(caplog) -> list[logging.LogRecord]:
    return [record for record in caplog.records if record.levelno >= logging.WARNING]


@requires_dtls_client
class TestFailedHandshakes:
    @pytest.fixture
    async def server(self):
        frames: list[bytes] = []
        port = free_udp_port()
        server = DTLSPSKServer(
            "127.0.0.1",
            port,
            psk_callback=psk_callback,
            frame_callback=frames.append,
            read_timeout=0.5,  # also how long a handshake may take
        )
        await server.async_start()
        try:
            yield server, port, frames
        finally:
            await server.async_stop()

    async def _fail(self, proc: subprocess.Popen, caplog) -> logging.LogRecord:
        """Wait for the server to report the failed handshake; return that one record."""
        try:
            deadline = time.monotonic() + 5
            while not _warnings_and_errors(caplog) and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
        finally:
            _finish(proc)
        await asyncio.sleep(0.1)
        records = _warnings_and_errors(caplog)
        assert len(records) == 1, [record.getMessage() for record in records]
        record = records[0]
        assert record.levelno == logging.WARNING
        assert record.exc_info is None, "a traceback for an expected event"
        assert record.getMessage().startswith("DTLS handshake with 127.0.0.1:")
        return record

    async def test_wrong_key_is_one_warning(self, server, caplog):
        server, port, frames = server
        record = await self._fail(_client_with(port, "00" * 16, TEST_PSK_IDENTITY), caplog)
        assert "no valid answer in time" in record.getMessage()
        assert frames == []
        assert not server.in_session

    async def test_unknown_identity_is_one_warning(self, server, caplog):
        server, port, _frames = server
        record = await self._fail(_client_with(port, TEST_PSK_KEY.hex(), "nobody-we-know"), caplog)
        assert "unknown PSK identity nobody…" in record.getMessage()
        assert "we-know" not in caplog.text  # identities are logged truncated

    async def test_identity_that_is_not_utf8_is_refused_quietly(self, server, caplog, monkeypatch):
        """OpenSSL hands the identity over as bytes; they need not be text."""
        server, port, _frames = server
        seen: list[str] = []
        monkeypatch.setattr(server, "_psk_callback", lambda identity: seen.append(identity))
        real_string = server_module.ffi.string

        def identity_bytes(cdata, *args):
            value = real_string(cdata, *args)
            return b"\xff\xfe-not-text" if value == TEST_PSK_IDENTITY.encode() else value

        monkeypatch.setattr(server_module.ffi, "string", identity_bytes)
        record = await self._fail(_client_with(port, TEST_PSK_KEY.hex(), TEST_PSK_IDENTITY), caplog)
        assert "not valid UTF-8" in record.getMessage()
        assert seen == [], "psk_callback was asked about an identity that is not text"

    async def test_cipher_mismatch_is_one_warning(self, server, caplog):
        server, port, _frames = server
        proc = _client_with(
            port,
            TEST_PSK_KEY.hex(),
            TEST_PSK_IDENTITY,
            ["-cipher", "PSK-AES256-CBC-SHA"],
        )
        record = await self._fail(proc, caplog)
        assert "no shared cipher" in record.getMessage()

    async def test_a_client_gets_in_after_a_failed_one(self, server, caplog):
        server, port, _frames = server
        await self._fail(_client_with(port, "00" * 16, TEST_PSK_IDENTITY), caplog)
        got_frame = asyncio.Event()
        server._frame_callback = lambda _f: got_frame.set()
        proc = _client(port)
        try:
            await _send_until(proc, got_frame)
        finally:
            _finish(proc)

    async def test_repeated_failures_are_rate_limited(self, server, caplog):
        server, port, _frames = server
        caplog.set_level(logging.DEBUG, logger="dtls_psk")
        for _ in range(3):
            proc = _client_with(port, TEST_PSK_KEY.hex(), "nobody-we-know")
            try:
                await asyncio.sleep(0.3)
            finally:
                _finish(proc)
        failures = [r for r in caplog.records if "handshake with" in r.getMessage()]
        assert len(failures) == 3
        assert [r.levelno for r in failures] == [logging.WARNING, logging.DEBUG, logging.DEBUG]

        # After the interval the next one is a warning again, and says what was skipped.
        server._last_handshake_warning -= server_module._HANDSHAKE_LOG_INTERVAL
        proc = _client_with(port, TEST_PSK_KEY.hex(), "nobody-we-know")
        try:
            await asyncio.sleep(0.3)
        finally:
            _finish(proc)
        last = [r for r in caplog.records if "handshake with" in r.getMessage()][-1]
        assert last.levelno == logging.WARNING
        assert "2 more failed since the last warning" in last.getMessage()


@requires_libssl
async def test_refused_client_hello_is_dropped_without_an_error(caplog, monkeypatch):
    """A cookie callback that refuses a ClientHello drops it; the server keeps listening."""
    monkeypatch.setattr(
        server_module, "_current_sender", lambda: None
    )  # makes both callbacks refuse
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    probe = _raw_socket()
    probe.settimeout(0.3)
    try:
        for _ in range(3):
            probe.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
        with pytest.raises(TimeoutError):
            await asyncio.to_thread(probe.recv, 4096)
        assert server._thread.is_alive()
        assert not any(record.levelno >= logging.ERROR for record in caplog.records)
        assert not any(record.exc_info for record in caplog.records)
    finally:
        probe.close()
        await server.async_stop()


@requires_libssl
async def test_client_hellos_that_keep_failing_become_an_error(caplog, monkeypatch):
    """Dropping is for the odd ClientHello; a listener that never works is reported."""
    monkeypatch.setattr(server_module, "_current_sender", lambda: None)
    monkeypatch.setattr(server_module, "_MAX_LISTEN_FAILURES", 3)
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    probe = _raw_socket()
    try:
        for _ in range(5):
            probe.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
            await asyncio.sleep(0.05)
        assert any("keeps failing" in str(record.exc_info) for record in caplog.records)
    finally:
        probe.close()
        await server.async_stop()


# --- a handshake that stalls is given up -------------------------------------


def test_handshake_cap_is_five_seconds() -> None:
    assert server_module._HANDSHAKE_TIMEOUT == 5.0


@requires_dtls_client
async def test_stalled_handshake_is_given_up_at_the_cap(caplog, monkeypatch):
    """A client that stops mid-handshake frees the server at the cap, not at read_timeout."""
    monkeypatch.setattr(server_module, "_HANDSHAKE_TIMEOUT", 0.4)
    got_frame = asyncio.Event()
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        read_timeout=30.0,
    )
    await server.async_start()
    stalled = await _stalled_client(port)
    started = time.monotonic()
    proc = None
    try:
        # While the stalled handshake is open, nobody else is answered.
        probe = _raw_socket()
        probe.settimeout(0.15)
        try:
            probe.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
            with pytest.raises(TimeoutError):
                await asyncio.to_thread(probe.recv, 4096)
        finally:
            probe.close()

        # Then the server gives up on it and serves the next client.
        deadline = started + 3
        while "no valid answer in time" not in caplog.text and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        assert "no valid answer in time" in caplog.text
        assert 0.3 < time.monotonic() - started < 1.5
        assert not any(record.levelno >= logging.ERROR for record in caplog.records)

        proc = _client(port)
        await _send_until(proc, got_frame)
        assert server.in_session
    finally:
        stalled.close()
        if proc is not None:
            _finish(proc)
        await server.async_stop()


@requires_libssl
async def test_short_read_timeout_still_bounds_the_handshake(caplog):
    """The cap is an upper bound: a shorter read_timeout applies as before."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: None,
        read_timeout=0.3,
    )
    await server.async_start()
    stalled = await _stalled_client(port)
    try:
        await asyncio.sleep(0.8)
        assert "no valid answer in time" in caplog.text
    finally:
        stalled.close()
        await server.async_stop()


# --- a server object outlives its event loop ---------------------------------


def _new_server(port: int, on_frame) -> DTLSPSKServer:
    return DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=on_frame, read_timeout=30.0
    )


async def _serve_one_frame(server: DTLSPSKServer, port: int, frames: list[bytes]) -> None:
    """Start the server on the running loop and check that it delivers a frame here."""
    got_frame = asyncio.Event()
    server._frame_callback = lambda data: (frames.append(data), got_frame.set())
    await server.async_start()
    proc = _client(port)
    try:
        await _send_until(proc, got_frame)
    finally:
        _finish(proc)
        await server.async_stop()


@requires_dtls_client
def test_restart_on_a_new_loop_after_the_server_stopped_itself(caplog) -> None:
    """The loop is closed without async_stop(), the server notices; a new loop can start it."""
    port = free_udp_port()
    frames: list[bytes] = []
    server = _new_server(port, frames.append)

    asyncio.run(server.async_start())  # the loop is closed with the server running
    thread = server._thread
    proc = _client(port)
    try:
        deadline = time.monotonic() + 5
        while thread.is_alive() and time.monotonic() < deadline:
            proc.stdin.write(_FRAME)
            proc.stdin.flush()
            time.sleep(0.05)
    finally:
        _finish(proc)
    assert not thread.is_alive()
    assert "event loop was closed" in caplog.text

    asyncio.run(_serve_one_frame(server, port, frames))
    assert frames
    assert frames[0] == _FRAME
    assert server._thread is not thread
    assert not server._thread.is_alive()


@requires_dtls_client
def test_restart_on_a_new_loop_while_the_old_run_is_still_listening() -> None:
    """Nothing has told the server its loop is gone yet: starting again still rebinds it."""
    port = free_udp_port()
    frames: list[bytes] = []
    server = _new_server(port, frames.append)

    asyncio.run(server.async_start())
    thread = server._thread
    assert thread.is_alive()

    asyncio.run(_serve_one_frame(server, port, frames))
    assert frames
    assert not thread.is_alive()
    assert server._thread is not thread


@requires_libssl
async def test_start_while_running_on_the_same_loop_is_still_a_no_op():
    server = _new_server(free_udp_port(), lambda _f: None)
    await server.async_start()
    run, thread = server._run, server._thread
    await server.async_start()
    assert server._run is run
    assert server._thread is thread
    await server.async_stop()


# --- an error that does not go away must not spin ----------------------------


@requires_libssl
async def test_serve_loop_backs_off_after_repeated_failures(caplog):
    calls: list[float] = []
    server = DTLSPSKServer(
        "127.0.0.1", free_udp_port(), psk_callback=psk_callback, frame_callback=lambda _f: None
    )

    def always_failing(_run) -> None:
        calls.append(time.monotonic())
        raise RuntimeError("it is broken")

    server._accept_and_stream = always_failing
    await server.async_start()
    thread = server._thread
    await asyncio.sleep(1.0)
    count = len(calls)

    started = time.monotonic()
    await server.async_stop()  # also during a wait between two tries
    assert time.monotonic() - started < 0.5
    assert not thread.is_alive()

    # Tries at about 0, 0.1, 0.3 and 0.7 s: a handful, not thousands.
    assert 2 <= count <= 6, count
    gaps = [later - earlier for earlier, later in itertools.pairwise(calls)]
    assert gaps == sorted(gaps), "the wait between tries should grow"
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert len(errors) == count
    assert sum(record.exc_info is not None for record in errors) == 1, "one traceback is enough"


@requires_dtls_client
async def test_serve_loop_recovers_after_failures(caplog):
    got_frame = asyncio.Event()
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: got_frame.set()
    )
    real = server._accept_and_stream
    failures = iter([RuntimeError("first"), RuntimeError("second")])

    def failing_twice(run) -> None:
        error = next(failures, None)
        if error is not None:
            raise error
        real(run)

    server._accept_and_stream = failing_twice
    await server.async_start()
    proc = _client(port)
    try:
        await _send_until(proc, got_frame)
        assert server.in_session
    finally:
        _finish(proc)
        await server.async_stop()


# --- a start that fails leaks no SSL_CTX --------------------------------------


class _CountingLib:
    """libssl, counting the SSL_CTX objects created and freed."""

    def __init__(self, real) -> None:
        self._real = real
        self.created = 0
        self.freed = 0

    def __getattr__(self, name: str):
        return getattr(self._real, name)

    def SSL_CTX_new(self, method):  # noqa: N802 - the C function's name
        self.created += 1
        return self._real.SSL_CTX_new(method)

    def SSL_CTX_free(self, ctx) -> None:  # noqa: N802
        self.freed += 1
        self._real.SSL_CTX_free(ctx)


def _counting_server(port: int, **kwargs) -> tuple[DTLSPSKServer, _CountingLib]:
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None, **kwargs
    )
    lib = _CountingLib(server._lib)
    server._lib = lib
    return server, lib


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


@requires_libssl
class TestNoContextLeak:
    async def test_cipher_list_of_the_wrong_type(self):
        port = free_udp_port()
        server, lib = _counting_server(port, cipher_list=b"PSK-AES128-GCM-SHA256")
        with pytest.raises(AttributeError):
            await server.async_start()
        assert (lib.created, lib.freed) == (1, 1)
        assert _port_is_free(port)
        await server.async_stop()

    async def test_callback_handle_cannot_be_made(self, monkeypatch):
        port = free_udp_port()
        server, lib = _counting_server(port)

        def no_callback(*_args, **_kwargs):
            raise MemoryError("no room for a callback")

        monkeypatch.setattr(server_module.ffi, "callback", no_callback)
        with pytest.raises(MemoryError):
            await server.async_start()
        assert (lib.created, lib.freed) == (1, 1)
        assert _port_is_free(port)

    async def test_cipher_list_openssl_rejects(self):
        port = free_udp_port()
        server, lib = _counting_server(port, cipher_list="NO-SUCH-CIPHER")
        with pytest.raises(RuntimeError, match="SSL_CTX_set_cipher_list"):
            await server.async_start()
        assert (lib.created, lib.freed) == (1, 1)
        assert _port_is_free(port)

    async def test_normal_start_and_stop(self):
        server, lib = _counting_server(free_udp_port())
        await server.async_start()
        assert (lib.created, lib.freed) == (1, 0)
        await server.async_stop()
        assert (lib.created, lib.freed) == (1, 1)


# --- OpenSSL only ever sees one datagram, from the right sender --------------
#
# The thread reads the socket and hands OpenSSL one datagram per call. These
# are the cases where OpenSSL reading the socket itself went wrong.

_PLAINTEXT_FATAL_ALERT = b"\x15\xfe\xfd\x00\x00" + (9).to_bytes(6, "big") + b"\x00\x02\x02\x28"

_FLOOD_SCRIPT = """
import socket, sys, time
port, payload, seconds = int(sys.argv[1]), bytes.fromhex(sys.argv[2]), float(sys.argv[3])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setblocking(False)
end = time.monotonic() + seconds
while time.monotonic() < end:
    for _ in range(200):
        try:
            sock.sendto(payload, ("127.0.0.1", port))
        except OSError:
            continue
"""


def _flood_process(port: int, payload: bytes, seconds: float) -> subprocess.Popen:
    """Another process sending ``payload`` to the port as fast as it can."""
    return subprocess.Popen(
        [sys.executable, "-I", "-c", _FLOOD_SCRIPT, str(port), payload.hex(), str(seconds)]
    )


@requires_libssl
async def test_empty_datagrams_do_not_stop_the_listener(caplog):
    """Bursts of empty datagrams: every ClientHello is still answered, and nothing is logged."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    stranger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client = _raw_socket()
    client.settimeout(1)
    try:
        for _ in range(12):
            for _ in range(60):
                stranger.sendto(b"", ("127.0.0.1", port))
            client.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
            reply = await asyncio.to_thread(client.recv, 4096)
            assert _handshake_type(reply) == 3
        assert server._thread.is_alive()
        after_start = [r for r in caplog.records if "server started" not in r.getMessage()]
        assert after_start == [], [r.getMessage() for r in after_start]
    finally:
        stranger.close()
        client.close()
        await server.async_stop()


@requires_libssl
@pytest.mark.parametrize("payload", [_PLAINTEXT_FATAL_ALERT, b""], ids=["alert", "empty"])
async def test_stranger_datagram_behind_the_client_hello_is_not_read(payload, caplog):
    """What a stranger queues right behind a client's ClientHello does not touch its handshake."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    client, stranger = _raw_socket(), _raw_socket()
    try:
        cookie = await _raw_cookie(client, port)
        client.sendto(_raw_client_hello(cookie, 1), ("127.0.0.1", port))
        for _ in range(5):
            stranger.sendto(payload, ("127.0.0.1", port))
        reply = await asyncio.to_thread(client.recv, 4096)
        assert _handshake_type(reply) == 2  # the ServerHello
        await asyncio.sleep(0.3)
        assert _warnings_and_errors(caplog) == [], caplog.text  # the handshake is still open
        stranger.setblocking(False)
        with pytest.raises(BlockingIOError):
            stranger.recv(4096)
    finally:
        client.close()
        stranger.close()
        await server.async_stop()


@requires_libssl
async def test_empty_datagram_from_the_client_does_not_fail_its_handshake(caplog):
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    client = await _stalled_client(port)
    try:
        for _ in range(5):
            client.sendto(b"", ("127.0.0.1", port))
        await asyncio.sleep(0.3)
        assert _warnings_and_errors(caplog) == [], caplog.text
    finally:
        client.close()
        await server.async_stop()


@requires_dtls_client
@pytest.mark.parametrize(
    "payload",
    [_PLAINTEXT_FATAL_ALERT, b"", _raw_client_hello(b"", 0)],
    ids=["alerts", "empty", "client-hellos"],
)
async def test_handshake_and_session_survive_a_stream_from_a_stranger(payload, caplog):
    """A stranger sending steadily cannot fail a client's handshake or end its session."""
    ends: list[str] = []
    got_frame = asyncio.Event()
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        session_end_callback=ends.append,
    )
    await server.async_start()
    try:
        with _Junk(port, payload=payload, interval=0.0005):
            await asyncio.sleep(0.05)
            for _ in range(3):  # three handshakes in a row, all under the stream
                proc = _client(port)
                try:
                    got_frame.clear()
                    await _send_until(proc, got_frame)
                    assert server.in_session
                    server.abort_session()
                    while server.in_session:
                        await asyncio.sleep(0.01)
                finally:
                    _finish(proc)
        await asyncio.sleep(0.05)
        assert ends == ["aborted"] * 3
        assert _warnings_and_errors(caplog) == [], caplog.text
    finally:
        await server.async_stop()


@requires_libssl
@pytest.mark.parametrize(
    "payload",
    [_raw_client_hello(b"", 0), b"", b"\x00" * 20],
    ids=["client-hellos", "empty", "junk"],
)
async def test_stop_works_under_a_flood_while_listening(payload, caplog):
    """As many datagrams as another process can send do not keep the server from stopping."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    thread = server._thread
    flood = _flood_process(port, payload, 3.0)
    try:
        await asyncio.sleep(1.0)  # the interpreter starts, then the flood is at full rate
        assert flood.poll() is None
        started = time.monotonic()
        await server.async_stop()
        assert time.monotonic() - started < 0.5
        assert not thread.is_alive()
        assert "did not exit in time" not in caplog.text
        assert _port_is_free(port)
    finally:
        flood.kill()
        flood.wait(5)


# --- start and stop do not cross ---------------------------------------------


@requires_libssl
async def test_stop_during_a_restart_leaves_the_server_stopped():
    """async_stop() arriving while async_start() ends a leftover run is not undone by it."""
    port = free_udp_port()
    server = _new_server(port, lambda _f: None)
    await server.async_start()
    first_thread = server._thread

    # As after an event loop closed without async_stop(): the next start restarts.
    gone = asyncio.new_event_loop()
    gone.close()
    server._loop = gone

    # Hold the restart at the point where it waits for the old run to end.
    reached, release = asyncio.Event(), asyncio.Event()
    real_end_run = server._end_run
    held = False

    async def end_run_held_once(run, thread) -> None:
        nonlocal held
        if not held:
            held = True
            run.stop.set()  # as the real one does first; then it waits for the thread
            run.wake()
            reached.set()
            await release.wait()
        await real_end_run(run, thread)

    server._end_run = end_run_held_once
    starting = asyncio.create_task(server.async_start())
    await asyncio.wait_for(reached.wait(), 2)

    await server.async_stop()  # finds no run of its own to stop
    release.set()
    await asyncio.wait_for(starting, 5)

    assert server._run is None, "async_start() started a server after async_stop()"
    assert not first_thread.is_alive()
    assert server._thread is first_thread  # no new thread
    assert _port_is_free(port)


def _server_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "dtls-psk-server"]


async def _hold_first_end_run(server: DTLSPSKServer) -> tuple[asyncio.Event, asyncio.Event]:
    """Make the next _end_run() signal its run, then wait until released."""
    reached, release = asyncio.Event(), asyncio.Event()
    real_end_run = server._end_run
    held = False

    async def end_run_held_once(run, thread) -> None:
        nonlocal held
        if not held:
            held = True
            if run is not None:
                run.stop.set()  # as the real one does first; then it waits for the thread
                run.wake()
            reached.set()
            await release.wait()
        await real_end_run(run, thread)

    server._end_run = end_run_held_once
    return reached, release


async def _started_on_a_closed_loop(port: int) -> DTLSPSKServer:
    """A running server whose event loop is gone, so that the next start restarts it."""
    server = _new_server(port, lambda _f: None)
    await server.async_start()
    gone = asyncio.new_event_loop()
    gone.close()
    server._loop = gone
    return server


@requires_libssl
async def test_second_start_during_a_restart_starts_the_server_once():
    port = free_udp_port()
    before = len(_server_threads())
    server = await _started_on_a_closed_loop(port)
    reached, release = await _hold_first_end_run(server)

    first = asyncio.create_task(server.async_start())
    await asyncio.wait_for(reached.wait(), 2)
    second = asyncio.create_task(server.async_start())  # the later call: it decides
    await asyncio.sleep(0.05)
    release.set()
    await asyncio.wait_for(asyncio.gather(first, second), 5)

    assert server._run is not None
    assert server._thread.is_alive()
    assert server._loop is asyncio.get_running_loop()
    assert len(_server_threads()) == before + 1
    await server.async_stop()
    assert _port_is_free(port)


@requires_libssl
async def test_start_stop_start_ends_up_running():
    """The last call decides: a start made after a stop, during a restart, is not lost."""
    port = free_udp_port()
    before = len(_server_threads())
    server = await _started_on_a_closed_loop(port)
    reached, release = await _hold_first_end_run(server)

    first = asyncio.create_task(server.async_start())
    await asyncio.wait_for(reached.wait(), 2)
    stopping = asyncio.create_task(server.async_stop())
    await asyncio.sleep(0.05)
    last = asyncio.create_task(server.async_start())
    await asyncio.sleep(0.05)
    release.set()
    await asyncio.wait_for(asyncio.gather(first, stopping, last), 5)

    assert server._run is not None, "the last call was async_start(), yet nothing runs"
    assert server._thread.is_alive()
    assert len(_server_threads()) == before + 1
    await server.async_stop()
    assert _port_is_free(port)


@requires_libssl
async def test_start_stop_start_stop_ends_up_stopped():
    port = free_udp_port()
    before = len(_server_threads())
    server = await _started_on_a_closed_loop(port)
    reached, release = await _hold_first_end_run(server)

    first = asyncio.create_task(server.async_start())
    await asyncio.wait_for(reached.wait(), 2)
    calls = [asyncio.create_task(server.async_stop())]
    await asyncio.sleep(0.02)
    calls.append(asyncio.create_task(server.async_start()))
    await asyncio.sleep(0.02)
    calls.append(asyncio.create_task(server.async_stop()))
    await asyncio.sleep(0.02)
    release.set()
    await asyncio.wait_for(asyncio.gather(first, *calls), 5)

    assert server._run is None
    assert len(_server_threads()) == before
    assert _port_is_free(port)


@requires_libssl
async def test_bind_failure_reaches_the_start_that_decides():
    """When starts overlap, the one that ends up binding is the one that gets the error."""
    port = free_udp_port()
    server = await _started_on_a_closed_loop(port)
    reached, release = await _hold_first_end_run(server)

    def no_bind() -> socket.socket:
        raise OSError(errno.EADDRINUSE, "Address already in use")

    server._bind = no_bind
    first = asyncio.create_task(server.async_start())
    await asyncio.wait_for(reached.wait(), 2)
    last = asyncio.create_task(server.async_start())
    await asyncio.sleep(0.05)
    release.set()
    results = await asyncio.wait_for(asyncio.gather(first, last, return_exceptions=True), 5)

    assert results[0] is None  # gave way to the later call
    assert isinstance(results[1], OSError)
    assert server._run is None
    await server.async_stop()


@requires_libssl
async def test_stop_and_start_together_restart_the_server():
    """A start issued while a stop still waits for the thread waits too, then binds."""
    port = free_udp_port()
    before = len(_server_threads())
    server = _new_server(port, lambda _f: None)
    for _ in range(20):
        await server.async_start()
        old_thread = server._thread
        await asyncio.gather(server.async_stop(), server.async_start())
        assert server._run is not None
        assert server._thread is not old_thread
        assert server._thread.is_alive()
        assert not old_thread.is_alive()
        await server.async_stop()
    assert len(_server_threads()) == before
    assert _port_is_free(port)


@requires_libssl
async def test_start_and_stop_together_leave_the_server_stopped():
    port = free_udp_port()
    before = len(_server_threads())
    server = _new_server(port, lambda _f: None)
    for _ in range(5):
        await asyncio.gather(server.async_start(), server.async_stop())  # from stopped
        assert server._run is None
        await server.async_start()
        await asyncio.gather(server.async_start(), server.async_stop())  # from running
        assert server._run is None
    assert len(_server_threads()) == before
    assert _port_is_free(port)


@requires_dtls_client
def test_start_on_another_loop_moves_the_server_there() -> None:
    """The first loop is still open, just not this one: callbacks must come to the new loop."""
    port = free_udp_port()
    frames: list[bytes] = []
    server = _new_server(port, frames.append)

    first_loop = asyncio.new_event_loop()
    try:
        first_loop.run_until_complete(server.async_start())
        thread = server._thread
        assert thread.is_alive()

        asyncio.run(_serve_one_frame(server, port, frames))  # waits for a frame on its own loop
        assert frames
        assert not thread.is_alive()
        assert server._thread is not thread
    finally:
        first_loop.close()


def test_stop_wait_is_a_constant() -> None:
    """How long async_stop() waits does not depend on poll_interval."""
    assert server_module._STOP_WAIT == 5.0


@requires_dtls_client
@pytest.mark.parametrize("poll_interval", [0.01, 1.0, 1000])
async def test_stop_gives_up_after_the_same_wait_whatever_the_hint(
    poll_interval, caplog, monkeypatch
):
    monkeypatch.setattr(server_module, "_STOP_WAIT", 0.3)
    entered, release = threading.Event(), threading.Event()

    def slow_lookup(identity: str) -> bytes | None:
        entered.set()
        release.wait(10)
        return psk_callback(identity)

    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=slow_lookup,
        frame_callback=lambda _f: None,
        poll_interval=poll_interval,
    )
    await server.async_start()
    thread = server._thread
    proc = _client(port)
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        started = time.monotonic()
        await server.async_stop()
        assert 0.25 < time.monotonic() - started < 0.8
        assert "did not exit in time" in caplog.text
    finally:
        release.set()
        await asyncio.to_thread(thread.join, 5)
        _finish(proc)
    assert not thread.is_alive()


# --- a ClientHello that cannot be answered is not the listener's fault -------


def _receive_as_if_from(server: DTLSPSKServer, marker: bytes, sender: bytes) -> None:
    """Make datagrams that contain ``marker`` look as if ``sender`` had sent them."""
    real_receive = server._receive

    def receive(run):
        received = real_receive(run)
        if received is not None and marker in received[0]:
            return received[0], sender
        return received

    server._receive = receive


@requires_libssl
@pytest.mark.parametrize(
    "claimed_sender",
    [
        socket.inet_aton("255.255.255.255") + struct.pack("!H", 9),  # sending there is refused
        socket.inet_aton("127.0.0.1") + struct.pack("!H", 0),  # port 0: nowhere to answer
    ],
    ids=["broadcast", "port-0"],
)
async def test_unanswerable_client_hellos_do_not_stop_the_listener(
    claimed_sender, caplog, monkeypatch
):
    """Far more of them than the failure limit: the next real client is answered at once."""
    monkeypatch.setattr(server_module, "_MAX_LISTEN_FAILURES", 5)
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    marked = bytearray(_raw_client_hello(b"", 0))
    marked[30:34] = b"MARK"  # inside the random
    _receive_as_if_from(server, b"MARK", claimed_sender)
    await server.async_start()
    stranger, client = _raw_socket(), _raw_socket()
    client.settimeout(1)
    try:
        for _ in range(40):
            stranger.sendto(bytes(marked), ("127.0.0.1", port))
            await asyncio.sleep(0.002)
        await asyncio.sleep(0.1)
        started = time.monotonic()
        client.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
        reply = await asyncio.to_thread(client.recv, 4096)
        assert _handshake_type(reply) == 3
        assert time.monotonic() - started < 0.5
        assert _warnings_and_errors(caplog) == [], caplog.text
    finally:
        stranger.close()
        client.close()
        await server.async_stop()


# --- a socket that cannot be read ---------------------------------------------


def _break_recvfrom(monkeypatch, server: DTLSPSKServer, calls: list[float]) -> None:
    """Make every recvfrom() on the server's socket fail, as a broken socket would."""
    broken = server._run.sock
    real_recvfrom = socket.socket.recvfrom

    def recvfrom(sock, *args):
        if sock is broken:
            calls.append(time.monotonic())
            raise OSError(errno.EIO, "Input/output error")
        return real_recvfrom(sock, *args)

    monkeypatch.setattr(socket.socket, "recvfrom", recvfrom)


@requires_libssl
async def test_receive_error_while_listening_backs_off(caplog, monkeypatch):
    """The datagram stays queued and the socket readable: retrying at once would spin."""
    calls: list[float] = []
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    thread = server._thread
    _break_recvfrom(monkeypatch, server, calls)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.sendto(_raw_client_hello(b"", 0), ("127.0.0.1", port))
    await asyncio.sleep(1.0)
    count = len(calls)

    started = time.monotonic()
    await server.async_stop()
    assert time.monotonic() - started < 0.5
    assert not thread.is_alive()
    assert 2 <= count <= 6, count  # at about 0, 0.1, 0.3 and 0.7 s
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert len(errors) == count
    assert "Input/output error" in caplog.text


@requires_dtls_client
async def test_receive_error_in_a_session_ends_it_as_an_error(caplog, monkeypatch):
    ends: list[str] = []
    got_frame, ended = asyncio.Event(), asyncio.Event()

    def on_end(reason: str) -> None:
        ends.append(reason)
        ended.set()

    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda _f: got_frame.set(),
        read_timeout=30.0,
        session_end_callback=on_end,
    )
    await server.async_start()
    proc = _client(port)
    try:
        await _send_until(proc, got_frame)
        calls: list[float] = []
        _break_recvfrom(monkeypatch, server, calls)
        proc.stdin.write(_FRAME)
        proc.stdin.flush()
        await asyncio.wait_for(ended.wait(), 2)
        assert ends == ["error"]
        assert not server.in_session
        assert "the socket cannot be read" in caplog.text
    finally:
        _finish(proc)
        await server.async_stop()


@requires_dtls_client
async def test_memory_bio_is_freed_when_the_datagram_bio_cannot_be_made():
    """The SSL frees its BIOs, but only once it has been given them."""
    got_frame = asyncio.Event()
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: got_frame.set()
    )
    real = server._lib
    made: list[object] = []
    freed: list[object] = []
    failures = [True]  # the first datagram BIO cannot be made

    class Lib:
        def __getattr__(self, name: str):
            return getattr(real, name)

        def BIO_new(self, method):  # noqa: N802 - the C function's name
            bio = real.BIO_new(method)
            made.append(bio)
            return bio

        def BIO_new_dgram(self, fd, close_flag):  # noqa: N802
            if failures:
                failures.pop()
                return _openssl.ffi.NULL
            return real.BIO_new_dgram(fd, close_flag)

        def BIO_free(self, bio) -> int:  # noqa: N802
            freed.append(bio)
            return real.BIO_free(bio)

    server._lib = Lib()
    await server.async_start()
    proc = _client(port)
    try:
        await _send_until(proc, got_frame)  # the serve loop tried again and works
        assert len(made) == 2
        assert freed == [made[0]], "the memory BIO of the failed attempt was not freed"
    finally:
        _finish(proc)
        await server.async_stop()


# --- one datagram is one datagram, however long --------------------------------


def _big_sender() -> socket.socket:
    sock = _raw_socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 200_000)  # macOS caps datagrams by it
    return sock


@requires_libssl
async def test_long_datagram_is_one_client_hello():
    """Several ClientHellos in one long datagram get one answer, as from a socket read."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    client = _big_sender()
    client.settimeout(0.4)
    try:
        hello = _raw_client_hello(b"", 0)
        chunk = 16384 + 13  # what DTLSv1_listen reads at a time
        datagram = b"".join(hello + bytes(chunk - len(hello)) for _ in range(3)) + hello
        client.sendto(datagram, ("127.0.0.1", port))
        answers = 0
        with contextlib.suppress(TimeoutError):
            while True:
                reply = await asyncio.to_thread(client.recv, 4096)
                assert _handshake_type(reply) == 3
                answers += 1
        assert answers == 1
    finally:
        client.close()
        await server.async_stop()


@requires_libssl
async def test_tail_of_a_long_datagram_is_not_read_as_another(caplog):
    """In a handshake too: what follows the part that was read is gone, not the next datagram."""
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    client = await _stalled_client(port)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 200_000)
    try:
        # Empty records for as much as is taken off the socket, then fatal alerts back to
        # back. Where a second read would start is OpenSSL's business, so try every
        # alignment of the alerts.
        alert = _PLAINTEXT_FATAL_ALERT
        for shift in range(len(alert)):
            head = bytes(server_module._MAX_DATAGRAM + shift)
            tail = alert * ((40000 - len(head)) // len(alert))
            client.sendto(head + tail, ("127.0.0.1", port))
        await asyncio.sleep(0.4)
        assert _warnings_and_errors(caplog) == [], caplog.text  # the handshake is still open
    finally:
        client.close()
        await server.async_stop()


# --- an application record with nothing in it ----------------------------------


@requires_dtls_client
async def test_empty_application_record_does_not_end_the_session():
    """SSL_read() returning 0 with no error and no close_notify is an empty record.

    OpenSSL 3.0 and 3.1 report one that way; later versions drop it. No client
    at hand sends one (OpenSSL's own write call refuses to), so this plays
    OpenSSL's part: the next reads say what 3.0 would say.
    """
    ends: list[str] = []
    frames: list[bytes] = []
    got_frame = asyncio.Event()
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1",
        port,
        psk_callback=psk_callback,
        frame_callback=lambda data: (frames.append(data), got_frame.set()),
        session_end_callback=ends.append,
    )
    real = server._lib
    empty_records = 0
    reported: list[int] = []

    class Lib:
        def __getattr__(self, name: str):
            return getattr(real, name)

        def SSL_read(self, ssl, buf, num) -> int:  # noqa: N802 - the C function's name
            nonlocal empty_records
            if empty_records:
                empty_records -= 1
                reported.append(0)
                return 0
            reported.append(1)
            return real.SSL_read(ssl, buf, num)

        def SSL_get_error(self, ssl, ret) -> int:  # noqa: N802
            if ret == 0 and reported[-1] == 0:
                return _openssl.SSL_ERROR_SYSCALL
            return real.SSL_get_error(ssl, ret)

    server._lib = Lib()
    await server.async_start()
    proc = _client(port)
    try:
        await _send_until(proc, got_frame)
        empty_records = 3
        frames.clear()
        got_frame.clear()
        await _send_until(proc, got_frame)
        await asyncio.sleep(0.1)
        assert reported.count(0) == 3
        assert frames, "the frame that came with the empty records was lost"
        assert all(frame == _FRAME for frame in frames)
        assert server.in_session
        assert ends == []
    finally:
        _finish(proc)
        await server.async_stop()


# --- a lost flight is sent again ------------------------------------------------


@requires_libssl
async def test_server_resends_its_flight_to_a_silent_client():
    """The ServerHello flight comes again after about a second if the client says nothing.

    On a lossy link this is what lets a handshake complete. The server asks
    OpenSSL to resend through DTLSv1_handle_timeout, a macro whose control
    number is copied by hand: this is the test that it is the right one.
    """
    port = free_udp_port()
    server = DTLSPSKServer(
        "127.0.0.1", port, psk_callback=psk_callback, frame_callback=lambda _f: None
    )
    await server.async_start()
    client = await _stalled_client(port)  # has just received the first ServerHello
    started = time.monotonic()
    client.settimeout(0.1)
    try:
        resent_after = None
        while resent_after is None and time.monotonic() - started < 2.5:
            try:
                datagram = await asyncio.to_thread(client.recv, 4096)
            except TimeoutError:
                continue
            if _handshake_type(datagram) == 2:  # the ServerHello, again
                resent_after = time.monotonic() - started
        assert resent_after is not None, "the server never sent its flight again"
        assert 0.7 < resent_after < 1.8, resent_after  # OpenSSL's first timeout is 1 s
    finally:
        client.close()
        await server.async_stop()
