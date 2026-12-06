"""Asyncio-facing DTLS-PSK server built on OpenSSL via cffi."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import math
import os
import selectors
import socket
import struct
import threading
import time
from collections.abc import Callable
from typing import Any, cast

from ._openssl import (
    BIO_C_SET_BUF_MEM_EOF_RETURN,
    BIO_CTRL_DGRAM_SET_PEER,
    BIO_CTRL_RESET,
    BIO_NOCLOSE,
    DTLS_CTRL_HANDLE_TIMEOUT,
    SSL_ERROR_SYSCALL,
    SSL_ERROR_WANT_READ,
    SSL_ERROR_ZERO_RETURN,
    ffi,
    get_error_string,
    load_libssl,
)

_LOGGER = logging.getLogger(__name__)

# Read buffer size: the largest application datagram delivered whole
_READ_BUF_SIZE = 4096

# How much of a datagram is taken off the socket; the rest is cut off, as it is
# for any reader with a buffer this size. It is what DTLSv1_listen reads in one
# go, SSL3_RT_MAX_PLAIN_LENGTH + DTLS1_RT_HEADER_LENGTH (openssl/ssl3.h,
# openssl/dtls1.h), and no more than OpenSSL's record layer reads in one go.
# It matters because OpenSSL gets the datagram through a memory BIO, which is
# a byte stream: what one read did not take would still be there for the
# next, and be handled as if it were another datagram.
_MAX_DATAGRAM = 16384 + 13

# Records read from one datagram before the thread looks at its flags again
_MAX_RECORDS = 64

# The serve thread sleeps in select() until a datagram, a wake-up from the
# event loop side or its next deadline. The tick is only the longest it sleeps
# when none of those comes: a safety net, taken from the poll_interval hint.
_MIN_TICK = 0.01
_MAX_TICK = 1.0

# A handshake takes a few round trips. A client that passes the cookie
# exchange and then stalls holds the server, so it gets this long at most
# (less if read_timeout is shorter).
_HANDSHAKE_TIMEOUT = 5.0

# During a handshake, how often OpenSSL is asked whether a flight's timer has
# run out and it has to be sent again.
_HANDSHAKE_TICK = 0.2

# How long async_stop() waits for the thread to exit before it gives up with
# a warning. The thread is woken at once, so this only runs out when
# something holds it: in practice a psk_callback that does not return.
_STOP_WAIT = 5.0

# A failed handshake is an expected event (wrong key, unknown identity, a
# client that went away) and anyone can cause one: at most one WARNING per
# interval, the rest at DEBUG.
_HANDSHAKE_LOG_INTERVAL = 10.0

# DTLSv1_listen failing this many times in a row is no longer one bad
# ClientHello after another but a fault: let the serve loop deal with it.
_MAX_LISTEN_FAILURES = 50

# After an unexpected error the serve loop waits before it tries again, twice
# as long each time in a row up to the maximum, so that a fault that does not
# go away costs a line in the log now and then instead of a busy core.
_RETRY_FIRST = 0.1
_RETRY_MAX = 5.0

# Cookie secret for DTLSv1_listen DoS protection: per process, never sent
_cookie_secret = os.urandom(32)
_COOKIE_LEN = 16


def _make_cookie(peer: bytes) -> bytes:
    """Return the cookie for a client, identified by its raw address and port.

    An HMAC over the peer under the per-process secret, as in OpenSSL's own
    DTLS server: a cookie is only good from the address it was sent to, so a
    sender must be able to receive at the address it claims before the server
    spends anything on its handshake.
    """
    return hmac.new(_cookie_secret, peer, "sha256").digest()[:_COOKIE_LEN]


def _cookie_matches(peer: bytes, cookie: bytes) -> bool:
    """Whether ``cookie`` is the one issued to ``peer``."""
    return hmac.compare_digest(cookie, _make_cookie(peer))


def _peer_bytes(address: tuple[str, int]) -> bytes:
    """Return a socket address as raw address, then port, in network byte order (6 bytes)."""
    return socket.inet_aton(address[0]) + struct.pack("!H", address[1])


# The sender of the ClientHello that the thread is handing to DTLSv1_listen,
# for the cookie callbacks OpenSSL calls from inside it. Per thread: each
# server has its own.
_listening = threading.local()


def _current_sender() -> bytes | None:
    """Return who sent the ClientHello being answered (see _peer_bytes)."""
    return getattr(_listening, "sender", None)


def _peer_text(peer: bytes) -> str:
    """Format a peer (see _peer_bytes) for a log line."""
    if len(peer) == 6:
        return f"{socket.inet_ntoa(peer[:4])}:{struct.unpack('!H', peer[4:])[0]}"
    return peer.hex()


def _tick_from(poll_interval: float) -> float:
    """Turn the poll_interval hint into the thread's longest sleep.

    Any value is accepted: stopping and aborting do not depend on it.
    """
    try:
        value = float(poll_interval)
    except (TypeError, ValueError):
        return _MAX_TICK
    if math.isnan(value):
        return _MAX_TICK
    return min(max(value, _MIN_TICK), _MAX_TICK)


# Module-level cookie callbacks — these don't need instance context.
# Must be kept alive as module-level references to prevent GC.
# Returning 0 makes DTLSv1_listen fail for that ClientHello, which _listen()
# treats as the ClientHello dropped.
@ffi.callback("int(SSL *, unsigned char *, unsigned int *)")
def _cookie_generate(_ssl: Any, cookie: Any, cookie_len: Any) -> int:
    """Generate the cookie for the client whose ClientHello is being answered."""
    try:
        peer = _current_sender()
        if peer is None:
            _LOGGER.warning("No peer address for a DTLS ClientHello; dropping it")
            return 0
        tag = _make_cookie(peer)
        ffi.memmove(cookie, tag, len(tag))
        cookie_len[0] = len(tag)
    except Exception:
        _LOGGER.exception("Error generating a DTLS cookie")
        return 0
    return 1


@ffi.callback("int(SSL *, const unsigned char *, unsigned int)")
def _cookie_verify(_ssl: Any, cookie: Any, cookie_len: int) -> int:
    """Verify that a ClientHello's cookie was issued to the address it comes from."""
    try:
        if cookie_len != _COOKIE_LEN:
            return 0
        peer = _current_sender()
        if peer is None:
            return 0
        received = bytes(ffi.buffer(cookie, cookie_len))
        return 1 if _cookie_matches(peer, received) else 0
    except Exception:
        _LOGGER.exception("Error verifying a DTLS cookie")
        return 0


class _Run:
    """What the serve thread owns from one async_start() to the matching stop.

    The thread is the only user of the socket and the SSL_CTX once it has
    started, and it alone releases them, when it exits. The event loop side
    only sets the flags and wakes the thread. So nothing is ever closed or
    freed under a thread that is still running, however slowly it stops.
    """

    def __init__(self, sock: socket.socket, ctx: Any, psk_cb_handle: Any) -> None:
        self.sock = sock
        self.ctx = ctx
        # The cffi callback must stay referenced for as long as the SSL_CTX lives
        self.psk_cb_handle = psk_cb_handle
        # Set by async_stop(): leave now
        self.stop = threading.Event()
        # Set by abort_session(): end the current session now, so the server
        # is free for a new client instead of staying with the old one until
        # read_timeout.
        self.abort = threading.Event()
        self.in_session = False

        # The thread sleeps in select() on the UDP socket and on one end of a
        # socket pair; a byte written to the other end wakes it at once.
        self._wake_lock = threading.Lock()
        self._wake_recv: socket.socket | None = None
        self._wake_send: socket.socket | None = None
        self.selector: selectors.BaseSelector | None = None
        try:
            self._wake_recv, self._wake_send = socket.socketpair()
            self._wake_recv.setblocking(False)
            self._wake_send.setblocking(False)
            self.selector = selectors.DefaultSelector()
            self.selector.register(sock, selectors.EVENT_READ)
            self.selector.register(self._wake_recv, selectors.EVENT_READ)
        except BaseException:
            self.close_waiting()
            raise

    def wake(self) -> None:
        """Make the thread look at its flags now (callable from any thread)."""
        # The lock keeps this from writing to a descriptor the thread is
        # closing, which the process could already have reused.
        with self._wake_lock:
            if self._wake_send is not None:
                # A full buffer means a wake-up is already pending
                with contextlib.suppress(OSError):
                    self._wake_send.send(b"\0")

    def wait(self, timeout: float) -> bool:
        """Sleep until the UDP socket is readable, a wake-up or the timeout.

        Return whether the UDP socket is readable. Thread side only.
        """
        assert self.selector is not None, "waiting on a released run"
        readable = False
        for key, _events in self.selector.select(max(timeout, 0.0)):
            if key.fileobj is self.sock:
                readable = True
            elif self._wake_recv is not None:
                with contextlib.suppress(OSError):
                    self._wake_recv.recv(64)
        return readable

    def close_waiting(self) -> None:
        """Close the selector and the wake-up pair (by whoever owns the run)."""
        if self.selector is not None:
            self.selector.close()
            self.selector = None
        with self._wake_lock:
            for end in (self._wake_recv, self._wake_send):
                if end is not None:
                    with contextlib.suppress(OSError):
                        end.close()
            self._wake_recv = self._wake_send = None


class DTLSPSKServer:
    """DTLS 1.2 server that authenticates clients with a pre-shared key (PSK).

    Listens on one UDP port, answers each ClientHello with a cookie exchange,
    completes the handshake with the key ``psk_callback`` returns for the
    client's PSK identity, and hands every decrypted application datagram to
    ``frame_callback``.

    Use it from asyncio: construct it anywhere, then ``await async_start()``
    on the event loop that should receive the callbacks, and
    ``await async_stop()`` on that loop when done. ``abort_session()`` and
    ``in_session`` are meant for that loop too. Nothing here blocks the loop.

    Arguments (everything after ``port`` is keyword-only):

    host, port
        IPv4 address and UDP port to bind.
    psk_callback
        ``psk_callback(identity) -> bytes | None``: the key for a PSK
        identity, or ``None`` to refuse the client. It must be a plain
        synchronous function, must return quickly (the handshake waits for
        it) and must be safe to call from any thread: it is not guaranteed
        to run on the event loop.
    frame_callback
        ``frame_callback(data)``: called with each decrypted datagram, in
        order. Always called on the event loop that ran ``async_start()``.
        Its return value is ignored, so it must not be a coroutine function.
    read_timeout
        Seconds without a datagram after which a session is ended as
        ``"idle"``. A handshake is given the same time to complete, but
        never more than 5 seconds.
    poll_interval
        A tuning hint, in seconds, for how often the server looks at its
        state when nothing happens. An implementation may ignore it, any
        value is accepted, and no timing depends on it: ``async_stop()`` and
        ``abort_session()`` do not wait for a timeout.
    cipher_list
        OpenSSL cipher list offered to clients. The default allows only
        ``PSK-AES128-GCM-SHA256``.
    session_end_callback
        ``session_end_callback(reason)``: called once after a session
        (a completed handshake) ends, with ``"closed"`` (the client sent
        close_notify), ``"idle"`` (nothing for ``read_timeout``),
        ``"aborted"`` (``abort_session()``) or ``"error"`` (the connection
        failed). Always called on the event loop that ran ``async_start()``.
        Not called for a session cut short by ``async_stop()``.

    The server currently serves one client at a time: from the moment a
    client has passed the cookie exchange until its session ends, datagrams
    from any other address are dropped, so another client has to retry once
    the server is free. This is how it works today, not a guarantee; do not
    rely on it for exclusion.

    The constructor raises ``OpenSSLUnavailable`` if OpenSSL 3's libssl
    cannot be loaded.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        psk_callback: Callable[[str], bytes | None],
        frame_callback: Callable[[bytes], Any],
        read_timeout: float = 10.0,
        poll_interval: float = 1.0,
        cipher_list: str = "PSK-AES128-GCM-SHA256",
        session_end_callback: Callable[[str], Any] | None = None,
    ) -> None:
        self._lib = load_libssl()
        self._host = host
        self._port = port
        self._psk_callback = psk_callback
        self._frame_callback = frame_callback
        # The loop that ran async_start(); every callback is delivered on it.
        self._loop: asyncio.AbstractEventLoop | None = None
        self._read_timeout = read_timeout
        # Only a hint: the longest the thread sleeps when nothing happens
        self._tick = _tick_from(poll_interval)
        self._cipher_list = cipher_list
        self._session_end_callback = session_end_callback

        self._run: _Run | None = None
        self._thread: threading.Thread | None = None
        # async_start() and async_stop() calls, counted. Either may have to
        # wait for an old thread to exit; a call that finds a later one has
        # been made meanwhile leaves the field to it, so the last call decides.
        self._calls = 0

        # Thread side only. Why psk_callback's answer ended the handshake in
        # progress, for the line that reports the failure.
        self._psk_refusal: str | None = None
        # Rate limit for that line
        self._last_handshake_warning = -math.inf
        self._handshake_failures_not_warned = 0

    async def async_start(self) -> None:
        """Bind the UDP port and start serving.

        Callbacks are delivered on the event loop this runs on. Raises
        ``OSError`` if the port cannot be bound (address in use, address not
        on this host, no permission) and ``RuntimeError`` if OpenSSL rejects
        the configuration (for example an unknown ``cipher_list``); the
        server is then not running and ``async_start()`` may be tried again.

        A no-op if the server is already running on this event loop. If it
        was started on another event loop and never stopped, it is stopped
        and started again here, so that callbacks come to this loop.

        If an earlier ``async_stop()`` or ``async_start()`` is still waiting
        for the server to stop, this waits for it too before it binds. When
        calls overlap like that, the last one made decides: an earlier
        ``async_start()`` returns without starting anything, and without an
        error, once a later call has taken over.
        """
        loop = asyncio.get_running_loop()
        self._calls += 1
        call = self._calls
        run, thread = self._run, self._thread
        if run is not None:
            serving = thread is not None and thread.is_alive() and not run.stop.is_set()
            if serving and self._loop is loop:
                return
            # Left over from another event loop (closed without async_stop(),
            # or just not this one), or the server stopped by itself. End
            # that run and start afresh here.
            self._run = None
        if run is not None or (thread is not None and thread.is_alive()):
            # The old thread still holds the port: the leftover run above, or
            # one that an async_stop() or another async_start() is waiting
            # for right now. Wait for it as well.
            await self._end_run(run, thread)
            if self._calls != call:
                # A later async_stop() or async_start() was made meanwhile:
                # it decides whether the server runs.
                return

        self._loop = loop
        sock = self._bind()
        try:
            ctx, psk_cb_handle = self._setup_ctx()
        except BaseException:
            sock.close()
            raise
        try:
            run = _Run(sock, ctx, psk_cb_handle)
        except BaseException:
            self._lib.SSL_CTX_free(ctx)
            sock.close()
            raise
        thread = threading.Thread(
            target=self._serve_loop,
            args=(run,),
            name="dtls-psk-server",
            daemon=True,
        )
        try:
            thread.start()
        except BaseException:
            self._release(run)  # no thread took ownership
            raise
        self._run = run
        self._thread = thread
        _LOGGER.info("DTLS-PSK server started on %s:%d", self._host, self._port)

    def abort_session(self) -> None:
        """End the current session promptly, if there is one.

        The session ends with reason ``"aborted"`` and the server goes back
        to waiting for a client. A no-op between sessions, so it can never
        cut short the next client's session. Call it from the event loop.
        """
        run = self._run
        if run is not None and run.in_session:
            run.abort.set()
            run.wake()

    @property
    def in_session(self) -> bool:
        """Whether a client has completed a handshake and its session is open."""
        run = self._run
        return run is not None and run.in_session

    async def async_stop(self) -> None:
        """Stop serving, end any session and release the port.

        Safe to call on a server that never started or failed to start.

        The port and the OpenSSL state are released once serving has really
        stopped, which is normally before this returns. If that takes
        unusually long (in practice, a ``psk_callback`` that does not return),
        this logs a warning and returns anyway after a short wait; the port
        is then released as soon as serving does stop, and until then an
        ``async_start()`` on the same port raises ``OSError``.
        """
        self._calls += 1
        run, thread = self._run, self._thread
        self._run = None
        await self._end_run(run, thread)
        _LOGGER.info("DTLS-PSK server stopped")

    async def _end_run(self, run: _Run | None, thread: threading.Thread | None) -> None:
        """Tell a run to stop and wait, for a while, until its thread has exited."""
        if run is not None:
            run.stop.set()
            run.wake()

        if thread is not None and thread.is_alive():
            # join() blocks — keep it off the event loop. The thread closes
            # the socket and frees the SSL_CTX itself on its way out: doing
            # either from here could pull them from under a call in progress,
            # or let the thread read a recycled file descriptor.
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, thread.join, _STOP_WAIT)
            if thread.is_alive():
                _LOGGER.warning(
                    "DTLS server thread did not exit in time; it will release port %d when it does",
                    self._port,
                )

    def _bind(self) -> socket.socket:
        """Create the UDP socket and bind it; raise OSError if that fails."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # No SO_REUSEADDR: UDP has no lingering state to bind over, and on
            # Linux two UDP sockets that both set it can bind the same port,
            # so a second server would start without error and one of the two
            # would never see a datagram.
            sock.bind((self._host, self._port))
            # Non-blocking: the thread waits in select() with its own
            # deadlines and reads the datagrams itself.
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        _LOGGER.debug("UDP socket bound to %s:%d", self._host, self._port)
        return sock

    def _release(self, run: _Run) -> None:
        """Free a run's SSL_CTX and close its socket (by whoever owns the run)."""
        if run.ctx != ffi.NULL:
            self._lib.SSL_CTX_free(run.ctx)
            run.ctx = ffi.NULL
        run.psk_cb_handle = None
        run.close_waiting()
        with contextlib.suppress(OSError):
            run.sock.close()

    def _call_on_loop(self, run: _Run, callback: Callable[[Any], Any], arg: Any) -> None:
        """Schedule a user callback on the loop that ran async_start().

        If that loop has been closed without async_stop(), there is nobody
        left to deliver to: say so once and end the run.
        """
        loop = self._loop
        assert loop is not None, "serving before async_start()"
        try:
            loop.call_soon_threadsafe(callback, arg)
        except RuntimeError:
            if not loop.is_closed():
                raise
            if not run.stop.is_set():
                run.stop.set()
                _LOGGER.warning(
                    "The event loop was closed while the DTLS server was running; "
                    "stopping the server on port %d",
                    self._port,
                )

    def _psk_server_callback(self, _ssl: Any, identity: Any, psk: Any, max_psk_len: int) -> int:
        """OpenSSL PSK callback — look up the key for a given identity.

        Returning 0 fails the handshake; _serve_client() reports it, with the
        reason left in _psk_refusal.
        """
        try:
            try:
                identity_str = cast("bytes", ffi.string(identity)).decode()
            except UnicodeDecodeError:
                # Refused rather than decoded loosely: two different byte
                # strings must never look like the same identity
                self._psk_refusal = "the PSK identity is not valid UTF-8"
                return 0
            key = self._psk_callback(identity_str)
            if key is None:
                self._psk_refusal = f"unknown PSK identity {identity_str[:6]}…"
                return 0
            if len(key) > max_psk_len:
                self._psk_refusal = f"the PSK is too long ({len(key)} > {max_psk_len} bytes)"
                return 0
            ffi.memmove(psk, key, len(key))
            _LOGGER.debug("PSK provided for identity: %s…", identity_str[:6])
            return len(key)
        except Exception:
            # The application's callback failed: that one is unexpected
            _LOGGER.exception("Error in PSK callback")
            self._psk_refusal = "psk_callback raised an exception"
            return 0

    def _take_psk_refusal(self) -> str | None:
        """Return and clear what the PSK callback left about the current handshake."""
        refusal, self._psk_refusal = self._psk_refusal, None
        return refusal

    def _handshake_failed(self, peer: bytes, reason: str) -> None:
        """Report a handshake that did not complete: one line, rate-limited."""
        now = time.monotonic()
        if now - self._last_handshake_warning < _HANDSHAKE_LOG_INTERVAL:
            self._handshake_failures_not_warned += 1
            _LOGGER.debug("DTLS handshake with %s failed: %s", _peer_text(peer), reason)
            return
        skipped = self._handshake_failures_not_warned
        self._last_handshake_warning = now
        self._handshake_failures_not_warned = 0
        _LOGGER.warning(
            "DTLS handshake with %s failed: %s%s",
            _peer_text(peer),
            reason,
            f" ({skipped} more failed since the last warning)" if skipped else "",
        )

    def _setup_ctx(self) -> tuple[Any, Any]:
        """Create and configure an SSL_CTX; return it with its PSK callback handle."""
        method = self._lib.DTLS_server_method()
        ctx = self._lib.SSL_CTX_new(method)
        if ctx == ffi.NULL:
            raise RuntimeError(f"SSL_CTX_new failed: {get_error_string()}")
        try:
            psk_cb_handle = self._configure_ctx(ctx)
        except BaseException:
            self._lib.SSL_CTX_free(ctx)  # whatever went wrong, not leaked
            raise
        return ctx, psk_cb_handle

    def _configure_ctx(self, ctx: Any) -> Any:
        """Set the callbacks and cipher list on an SSL_CTX; return the PSK callback handle."""
        # The caller must keep the handle referenced while the SSL_CTX lives
        psk_cb_handle = ffi.callback(
            "unsigned int(SSL *, const char *, unsigned char *, unsigned int)",
            self._psk_server_callback,
        )
        self._lib.SSL_CTX_set_psk_server_callback(ctx, psk_cb_handle)

        # Pin the suites; don't depend on the host OpenSSL's defaults
        if self._lib.SSL_CTX_set_cipher_list(ctx, self._cipher_list.encode()) != 1:
            raise RuntimeError(f"SSL_CTX_set_cipher_list failed: {get_error_string()}")

        # Cookie callbacks for DTLSv1_listen
        self._lib.SSL_CTX_set_cookie_generate_cb(ctx, _cookie_generate)
        self._lib.SSL_CTX_set_cookie_verify_cb(ctx, _cookie_verify)
        return psk_cb_handle

    def _serve_loop(self, run: _Run) -> None:
        """Run the server loop (in the background thread), then release the run."""
        failures = 0
        try:
            while not run.stop.is_set():
                started = time.monotonic()
                try:
                    self._accept_and_stream(run)
                    failures = 0
                except Exception as err:
                    if run.stop.is_set():
                        break
                    if time.monotonic() - started > _RETRY_MAX:
                        failures = 0  # it had been working: not the same trouble
                    failures += 1
                    delay = min(_RETRY_FIRST * 2 ** min(failures - 1, 16), _RETRY_MAX)
                    if failures == 1:
                        _LOGGER.exception(
                            "Unexpected error in DTLS server; trying again in %.1f s", delay
                        )
                    else:
                        # The traceback was logged the first time
                        _LOGGER.error(  # noqa: TRY400
                            "DTLS server failed again (%d times in a row): %r; "
                            "trying again in %.1f s",
                            failures,
                            err,
                            delay,
                        )
                    run.stop.wait(delay)
        finally:
            self._release(run)

    def _accept_and_stream(self, run: _Run) -> None:
        """Wait for a DTLS client, handshake, and read frames.

        OpenSSL never reads the socket. The thread receives each datagram,
        decides whether OpenSSL should see it, and if so puts that one
        datagram in a memory BIO for OpenSSL to read. So OpenSSL handles one
        datagram per call and comes back, whatever is queued behind it, and a
        datagram from anyone but the client of the session never reaches it.
        OpenSSL writes straight to the socket, through a datagram BIO whose
        destination only this thread sets.
        """
        ssl = self._lib.SSL_new(run.ctx)
        if ssl == ffi.NULL:
            raise RuntimeError(f"SSL_new failed: {get_error_string()}")
        addr = self._lib.BIO_ADDR_new()
        try:
            if addr == ffi.NULL:
                raise RuntimeError("BIO_ADDR_new failed")
            rbio = self._lib.BIO_new(self._lib.BIO_s_mem())
            if rbio == ffi.NULL:
                raise RuntimeError(f"BIO_new failed: {get_error_string()}")
            wbio = self._lib.BIO_new_dgram(run.sock.fileno(), BIO_NOCLOSE)
            if wbio == ffi.NULL:
                reason = get_error_string()
                self._lib.BIO_free(rbio)  # not the SSL's yet: nobody else would
                raise RuntimeError(f"BIO_new_dgram failed: {reason}")
            self._lib.SSL_set_bio(ssl, rbio, wbio)  # the SSL owns and frees both
            # An empty memory BIO means "nothing yet, try again", not end of file
            self._lib.BIO_ctrl(rbio, BIO_C_SET_BUF_MEM_EOF_RETURN, -1, ffi.NULL)

            peer = self._listen(run, ssl, rbio, wbio, addr)
            if peer is None:
                return
            try:
                self._serve_client(run, ssl, rbio, peer)
            finally:
                # close_notify to the client; it only writes
                self._lib.ERR_clear_error()
                self._lib.SSL_shutdown(ssl)
                self._lib.ERR_clear_error()
        finally:
            _listening.sender = None
            self._lib.SSL_free(ssl)
            if addr != ffi.NULL:
                self._lib.BIO_ADDR_free(addr)

    def _receive(self, run: _Run) -> tuple[bytes, bytes] | None:
        """Take the next datagram off the socket: its content and its sender, if any.

        Any error other than "nothing there" is raised: the socket would stay
        readable, and retrying at once would spin. The serve loop reports it
        and backs off.
        """
        try:
            data, address = run.sock.recvfrom(_MAX_DATAGRAM)
        except (BlockingIOError, InterruptedError):
            return None
        return data, _peer_bytes(address)

    def _receive_from(self, run: _Run, peer: bytes, timeout: float) -> bytes | None:
        """Wait up to ``timeout`` for a datagram from ``peer``; drop any other on the way.

        Return its content, or None on a timeout, a wake-up, or after a
        datagram that was dropped: the caller looks at its flags and deadlines
        and calls again. A datagram with nothing in it is never DTLS: dropped
        too, whoever sent it.
        """
        if not run.wait(min(timeout, self._tick)):
            return None
        received = self._receive(run)
        if received is None:
            return None
        data, sender = received
        if sender != peer or not data:
            return None
        return data

    def _give(self, rbio: Any, data: bytes) -> None:
        """Make ``data`` the one datagram OpenSSL reads next."""
        # Whatever OpenSSL left of the previous one is not part of this one
        self._lib.BIO_ctrl(rbio, BIO_CTRL_RESET, 0, ffi.NULL)
        if self._lib.BIO_write(rbio, data, len(data)) != len(data):
            raise RuntimeError(f"BIO_write failed: {get_error_string()}")
        self._lib.ERR_clear_error()  # SSL_get_error() needs an empty queue

    def _listen(self, run: _Run, ssl: Any, rbio: Any, wbio: Any, addr: Any) -> bytes | None:
        """Answer ClientHellos until one passes the cookie exchange; return its sender.

        None when the run is stopping. One datagram per turn: the flags are
        looked at between any two, however fast they arrive.
        """
        failures = 0
        while not run.stop.is_set():
            if not run.wait(self._tick):
                continue
            received = self._receive(run)
            if received is None:
                continue
            data, sender = received
            if not data:
                continue  # never DTLS
            if sender[4:] == b"\x00\x00":
                continue  # from port 0: there is nowhere to answer
            # Any answer goes to the sender of this datagram, and nowhere
            # else. From here on the BIO's destination is left alone: if this
            # ClientHello passes, its sender is the client of the session.
            port = struct.unpack("=H", sender[4:])[0]  # keeps the network byte order
            if self._lib.BIO_ADDR_rawmake(addr, socket.AF_INET, sender[:4], 4, port) != 1:
                raise RuntimeError(f"BIO_ADDR_rawmake failed: {get_error_string()}")
            self._lib.BIO_ctrl(wbio, BIO_CTRL_DGRAM_SET_PEER, 0, addr)

            self._give(rbio, data)
            # For the cookie callbacks. Left in place when the ClientHello
            # passes: the handshake checks its cookie once more.
            _listening.sender = sender
            ret = self._lib.DTLSv1_listen(ssl, addr)
            if ret >= 1:
                return sender
            if ret == 0:
                # Nothing usable yet. A first ClientHello (answered with the
                # cookie), a stale or malformed datagram: read the next one.
                failures = 0
                continue
            err = self._lib.SSL_get_error(ssl, ret)
            reason = get_error_string()
            if err == SSL_ERROR_SYSCALL:
                # The answer could not be sent to where this ClientHello says
                # it came from (a broadcast address, an unreachable one).
                # That is about the datagram, which anyone can send, not
                # about the listener: drop it and carry on.
                _LOGGER.debug("Could not answer a DTLS ClientHello from %s", _peer_text(sender))
                continue
            # That ClientHello could not be handled for another reason (a
            # cookie callback failed): drop it. Not worth more than a debug
            # line, unless it never stops.
            failures += 1
            if failures >= _MAX_LISTEN_FAILURES:
                raise RuntimeError(f"DTLSv1_listen keeps failing (ret={ret}, err={err}): {reason}")
            _LOGGER.debug("Dropped a DTLS ClientHello (ret=%d, err=%d): %s", ret, err, reason)
        return None

    def _serve_client(self, run: _Run, ssl: Any, rbio: Any, peer: bytes) -> None:
        """Handshake with the client that passed the cookie exchange, then stream."""
        _LOGGER.debug("DTLS ClientHello from %s, performing handshake...", _peer_text(peer))

        deadline = time.monotonic() + min(self._read_timeout, _HANDSHAKE_TIMEOUT)
        self._take_psk_refusal()
        # DTLSv1_listen kept the ClientHello for the handshake to start from
        self._lib.BIO_ctrl(rbio, BIO_CTRL_RESET, 0, ffi.NULL)
        self._lib.ERR_clear_error()
        while True:
            ret = self._lib.SSL_do_handshake(ssl)
            if ret == 1:
                break
            err = self._lib.SSL_get_error(ssl, ret)
            if err != SSL_ERROR_WANT_READ:
                # Unknown identity, no cipher in common...
                detail = f"{get_error_string()} (ret={ret}, err={err})"
                self._handshake_failed(peer, self._take_psk_refusal() or detail)
                return

            # Wait for the client's next datagram
            data = None
            next_turn = time.monotonic() + _HANDSHAKE_TICK
            while data is None:
                if run.stop.is_set():
                    return
                now = time.monotonic()
                if now >= deadline:
                    # DTLS drops a record that does not authenticate without a
                    # word, so a client with the wrong key ends up here too
                    self._handshake_failed(
                        peer, "no valid answer in time (a wrong key, or the client went away)"
                    )
                    return
                if now >= next_turn:
                    # DTLSv1_handle_timeout(): send the last flight again if
                    # its timer has run out. It reads nothing.
                    next_turn = now + _HANDSHAKE_TICK
                    self._lib.ERR_clear_error()
                    if self._lib.SSL_ctrl(ssl, DTLS_CTRL_HANDLE_TIMEOUT, 0, ffi.NULL) < 0:
                        self._handshake_failed(peer, f"gave up resending: {get_error_string()}")
                        return
                data = self._receive_from(run, peer, min(deadline, next_turn) - now)
            self._give(rbio, data)

        _LOGGER.info("DTLS handshake complete, streaming active")
        run.abort.clear()  # an abort aimed at a previous session doesn't apply
        run.in_session = True
        try:
            reason = self._read_frames(run, ssl, rbio, peer)
        except OSError as err:
            # The socket failed. The session is over for the application like
            # any other that broke; the listener meets the same error next
            # and deals with it.
            _LOGGER.warning("DTLS session lost, the socket cannot be read: %s", err)
            reason = "error"
        finally:
            run.in_session = False
        _LOGGER.info("DTLS streaming session ended (%s)", reason)
        if not run.stop.is_set() and self._session_end_callback is not None:
            self._call_on_loop(run, self._session_end_callback, reason)

    def _read_frames(self, run: _Run, ssl: Any, rbio: Any, peer: bytes) -> str:
        """Read frames until the session ends; return why it ended."""
        buf = ffi.new(f"unsigned char[{_READ_BUF_SIZE}]")
        last_frame = time.monotonic()
        # The datagram that completed the handshake may hold a first frame
        self._lib.ERR_clear_error()
        while not run.stop.is_set():
            # Everything in the datagram OpenSSL has: one record per call
            for _ in range(_MAX_RECORDS):
                ret = self._lib.SSL_read(ssl, buf, _READ_BUF_SIZE)
                if ret > 0:
                    last_frame = time.monotonic()
                    self._call_on_loop(run, self._frame_callback, bytes(ffi.buffer(buf, ret)))
                    self._lib.ERR_clear_error()
                    continue
                err = self._lib.SSL_get_error(ssl, ret)
                if not (ret == 0 and err == SSL_ERROR_SYSCALL and self._lib.ERR_peek_error() == 0):
                    break
                # An application record with nothing in it. OpenSSL 3.0 and
                # 3.1 report it like this; later versions drop it themselves.
                # Not a frame and not a failure: on to the next record.
            else:
                err = SSL_ERROR_WANT_READ  # enough from one datagram
            if err == SSL_ERROR_ZERO_RETURN:
                _LOGGER.info("DTLS client disconnected cleanly")
                return "closed"
            if err != SSL_ERROR_WANT_READ:
                _LOGGER.warning(
                    "SSL_read error (ret=%d, err=%d): %s",
                    ret,
                    err,
                    get_error_string(),
                )
                return "error"

            # Wait for the client's next datagram. One that holds no frame (a
            # retransmission, a record that does not authenticate) does not
            # count as activity.
            data = None
            while data is None:
                if run.stop.is_set():
                    return "stopped"
                if run.abort.is_set():
                    _LOGGER.info("DTLS session aborted")
                    return "aborted"
                idle_for = time.monotonic() - last_frame
                if idle_for >= self._read_timeout:
                    _LOGGER.info("No DTLS data for %.1fs, ending session", self._read_timeout)
                    return "idle"
                data = self._receive_from(run, peer, self._read_timeout - idle_for)
            self._give(rbio, data)
        return "stopped"
