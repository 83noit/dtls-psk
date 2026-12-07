"""Asyncio DTLS-PSK server built on OpenSSL via cffi."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import dataclasses
import hmac
import logging
import math
import os
import socket
import struct
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any, cast

from ._openssl import (
    BIO_C_SET_BUF_MEM_EOF_RETURN,
    BIO_CTRL_RESET,
    DTLS_CTRL_HANDLE_TIMEOUT,
    SSL_CTRL_SET_MTU,
    SSL_ERROR_SYSCALL,
    SSL_ERROR_WANT_READ,
    SSL_ERROR_ZERO_RETURN,
    SSL_OP_NO_QUERY_MTU,
    SSL_OP_NO_RENEGOTIATION,
    ffi,
    get_error_string,
    load_libssl,
)

_LOGGER = logging.getLogger(__name__)

# Read buffer size: the largest application datagram delivered whole
_READ_BUF_SIZE = 4096

# How much of a datagram OpenSSL is given; the rest is cut off. It is what
# DTLSv1_listen reads in one go, SSL3_RT_MAX_PLAIN_LENGTH +
# DTLS1_RT_HEADER_LENGTH (openssl/ssl3.h, openssl/dtls1.h), and no more than
# OpenSSL's record layer reads in one go. It matters because OpenSSL gets the
# datagram through a memory BIO, which is a byte stream: what one read did not
# take would still be there for the next, and be handled as if it were
# another datagram.
_MAX_DATAGRAM = 16384 + 13

# Records read from one datagram at most
_MAX_RECORDS = 64

# The largest datagram OpenSSL is told it may send. A memory BIO cannot say
# what the path takes, and OpenSSL would then cut its flights for 256 bytes.
_MTU = 1200

# A handshake takes a few round trips. A client that passes the cookie
# exchange and then stalls gets this long at most (less if read_timeout is
# shorter).
_HANDSHAKE_TIMEOUT = 5.0

# During a handshake, how often OpenSSL is asked whether a flight's timer has
# run out and it has to be sent again.
_HANDSHAKE_TICK = 0.2

# Handshakes open at once; when one more passes the cookie exchange, the
# oldest is given up. Passing the cookie exchange needs no key, so without a
# cap anyone could make the server hold any number of them.
_MAX_HANDSHAKES = 8

# Datagrams kept for a client while a step of its handshake runs off the loop
_MAX_QUEUED = 8

# Worker threads for handshake steps, per server start. A pool of the
# server's own, not the event loop's default executor: that one is shared
# with the application's other blocking work, and the handshake limit keeps
# running while a step waits in its queue. Two, so that one slow psk_callback
# does not hold up every other client's handshake.
_HANDSHAKE_WORKERS = 2

# ClientHellos from addresses the server does not know yet, handed to the
# cookie exchange per second at most, in all and from any one IP address
# (whatever its source port). The rest are dropped: that path is the costlier
# one, and the one a stranger controls. Other datagrams from unknown
# addresses are dropped before they count.
_LISTEN_RATE = 200
_LISTEN_RATE_PER_ADDRESS = 10

# A receive error repeats at once, every turn of the loop, because the
# datagram stays queued; a failed send does not. This many errors in a row,
# outside a send of ours and with no datagram received between them, within
# this many seconds, mean the socket cannot be read.
_RECEIVE_ERRORS = 10
_RECEIVE_ERROR_WINDOW = 0.1

# Above this many bytes waiting in the transport, a reply is dropped instead
# of queued: DTLS sends its flights again by itself.
_MAX_SEND_BUFFER = 64 * 1024

# How long a stop or a restart waits for the event loop that started the
# server to let go of it, when that loop runs in another thread.
_STOP_WAIT = 5.0

# A failed handshake is an expected event (wrong key, unknown identity, a
# client that went away) and anyone can cause one: at most one WARNING per
# interval, the rest at DEBUG.
_HANDSHAKE_LOG_INTERVAL = 10.0

# DTLSv1_listen failing this many times in a row is no longer one bad
# ClientHello after another but a fault.
_MAX_LISTEN_FAILURES = 50

# After an unexpected error the server drops what it receives for a while,
# twice as long each time in a row up to the maximum, so that a fault that
# does not go away costs a line in the log now and then instead of a busy
# event loop.
_RETRY_FIRST = 0.1
_RETRY_MAX = 5.0

# Cookie secret for DTLSv1_listen DoS protection: per process, never sent
_cookie_secret = os.urandom(32)
_COOKIE_LEN = 16

Address = tuple[str, int]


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


def _peer_bytes(address: Address) -> bytes:
    """Return a socket address as raw address, then port, in network byte order (6 bytes)."""
    return socket.inet_aton(address[0]) + struct.pack("!H", address[1])


def _peer_text(peer: bytes) -> str:
    """Format a peer (see _peer_bytes) for a log line."""
    if len(peer) == 6:
        return f"{socket.inet_ntoa(peer[:4])}:{struct.unpack('!H', peer[4:])[0]}"
    return peer.hex()


def _key(ssl: Any) -> int:
    """Identify an SSL object by its address, as OpenSSL hands it to a callback."""
    return int(ffi.cast("uintptr_t", ssl))


# Every live SSL object of every server, by _key(), for the callbacks OpenSSL
# calls from inside it: the cookie callbacks need the client's address, the
# PSK callback a place to say why it refused. Read from worker threads too
# (handshake steps), changed on event loops; each access is one dict
# operation.
_clients: dict[int, _Client] = {}


def _sender_of(ssl: Any) -> bytes | None:
    """Return who sent what ``ssl`` is working on (see _peer_bytes)."""
    client = _clients.get(_key(ssl))
    return None if client is None else client.peer


# Module-level cookie callbacks, kept referenced for as long as the module
# lives. Returning 0 makes DTLSv1_listen fail for that ClientHello, which
# _Serving._listen treats as the ClientHello dropped.
@ffi.callback("int(SSL *, unsigned char *, unsigned int *)")
def _cookie_generate(ssl: Any, cookie: Any, cookie_len: Any) -> int:
    """Generate the cookie for the client whose ClientHello is being answered."""
    try:
        peer = _sender_of(ssl)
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
def _cookie_verify(ssl: Any, cookie: Any, cookie_len: int) -> int:
    """Verify that a ClientHello's cookie was issued to the address it comes from."""
    try:
        if cookie_len != _COOKIE_LEN:
            return 0
        peer = _sender_of(ssl)
        if peer is None:
            return 0
        received = bytes(ffi.buffer(cookie, cookie_len))
        return 1 if _cookie_matches(peer, received) else 0
    except Exception:
        _LOGGER.exception("Error verifying a DTLS cookie")
        return 0


@dataclasses.dataclass(frozen=True)
class _Hooks:
    """What a _Serving takes from its DTLSPSKServer."""

    lib: Any
    port: int
    read_timeout: float
    frame: Callable[[bytes], None]
    session_end: Callable[[str], None]
    handshake_failed: Callable[[bytes, str], None]
    bind: Callable[[], socket.socket]


class _Client:
    """One SSL object with its two memory BIOs: one client, or the listener's spare.

    Lives on the event loop of its server, except while a step of its
    handshake runs in a worker thread (``running``). Whoever is the last to
    let go of it frees it: the loop when it ends a client that no worker
    holds, the worker when the client was ended while it ran. ``lock``
    decides which.
    """

    def __init__(self, lib: Any, ctx: Any, psk_cb_handle: Any) -> None:
        self._lib = lib
        # The PSK callback is the SSL_CTX's, and a handshake step may call it
        # after the server has let go of the context: keep it alive with us.
        self._psk_cb_handle = psk_cb_handle
        ssl = lib.SSL_new(ctx)
        if ssl == ffi.NULL:
            raise RuntimeError(f"SSL_new failed: {get_error_string()}")
        rbio = lib.BIO_new(lib.BIO_s_mem())
        if rbio == ffi.NULL:
            reason = get_error_string()
            lib.SSL_free(ssl)
            raise RuntimeError(f"BIO_new failed: {reason}")
        wbio = lib.BIO_new(lib.BIO_s_mem())
        if wbio == ffi.NULL:
            reason = get_error_string()
            lib.BIO_free(rbio)  # not the SSL's yet: nobody else would
            lib.SSL_free(ssl)
            raise RuntimeError(f"BIO_new failed: {reason}")
        lib.SSL_set_bio(ssl, rbio, wbio)  # the SSL owns and frees both
        # An empty memory BIO means "nothing yet, try again", not end of file
        lib.BIO_ctrl(rbio, BIO_C_SET_BUF_MEM_EOF_RETURN, -1, ffi.NULL)
        # The key is asked for once per client, during the handshake, never
        # from inside SSL_read on the event loop. The MTU: see _MTU.
        lib.SSL_set_options(ssl, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_QUERY_MTU)
        lib.SSL_ctrl(ssl, SSL_CTRL_SET_MTU, _MTU, ffi.NULL)
        self.ssl = ssl
        self.rbio = rbio
        self.wbio = wbio
        self.key = _key(ssl)

        # Who it is: the sender of the ClientHello the spare is answering,
        # then the client for good.
        self.address: Address | None = None
        self.peer: bytes | None = None
        self.in_session = False
        # Why the PSK callback refused, for the line that reports the failure
        self.psk_refusal: str | None = None

        # Event loop side only
        self.busy = False  # a handshake step is out, its result not handled yet
        self.queued: deque[bytes] = deque(maxlen=_MAX_QUEUED)
        self.deadline: asyncio.TimerHandle | None = None  # handshake cap, then idle
        self.last_frame = 0.0

        # Shared with the worker thread, under the lock
        self.lock = threading.Lock()
        self.running = False  # a worker is inside OpenSSL with it right now
        self.ended = False
        self._freed = False
        _clients[self.key] = self

    def end(self) -> None:
        """Forget it; free it now unless a worker still holds it (then the worker does)."""
        if self.deadline is not None:
            self.deadline.cancel()
            self.deadline = None
        with self.lock:
            self.ended = True
            free_now = not self.running
        if free_now:
            self.free()

    def free(self) -> None:
        """Release the SSL object (and its BIOs) once."""
        if self._freed:
            return
        self._freed = True
        _clients.pop(self.key, None)
        self._lib.SSL_free(self.ssl)
        self._psk_cb_handle = None


class _Endpoint(asyncio.DatagramProtocol):
    """The datagram protocol on one socket; hands everything to its _Serving.

    A server that has to re-bind gets a new endpoint, so whatever the old
    transport still reports (its connection_lost comes later) is told apart
    and ignored.
    """

    def __init__(self, serving: _Serving, sock: socket.socket) -> None:
        self.serving = serving
        self.sock = sock
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Keep the transport; close it at once if the server was stopped meanwhile."""
        self.transport = cast("asyncio.DatagramTransport", transport)
        if self.serving.endpoint is not self:
            self.close()

    def datagram_received(self, data: bytes, addr: Address) -> None:
        """One datagram from the socket."""
        if self.serving.endpoint is self:
            self.serving.received(data, addr)

    def error_received(self, exc: Exception) -> None:
        """Pass on a failed send or receive."""
        if self.serving.endpoint is self:
            self.serving.guarded(self.serving.error_received, exc)

    def connection_lost(self, exc: Exception | None) -> None:
        """Report a transport closed by asyncio after a fatal error; ignore our own close."""
        if self.serving.endpoint is self and exc is not None:
            self.serving.guarded(self.serving.socket_failed, exc)

    def close(self) -> None:
        """Close the transport, if there is one, and the socket: the port is free on return.

        abort(), not close(): it drops what waits to be sent and removes the
        transport's reader and writer at once, then closes the socket on its
        next turn. close() would keep a writer registered on the descriptor
        while replies wait, and closing the socket under it would leave that
        stale registration to the next socket given the same number. With
        nothing left registered, closing the socket here as well frees the
        port now, and leaves the transport nothing to do but forget it. On an event loop
        that is already closed, the transport cannot even schedule that: the
        socket is closed all the same, and the transport warns that it was
        never closed when it is collected: right away, as nothing else holds
        it then.
        """
        transport, self.transport = self.transport, None
        if transport is not None:
            with contextlib.suppress(RuntimeError):  # its event loop is closed
                transport.abort()
        with contextlib.suppress(OSError):
            self.sock.close()


class _Serving:
    """Everything from one async_start() to the matching stop, on one event loop.

    The socket's transport, the SSL_CTX and the clients belong to the loop
    that started it, and only that loop touches them, except where a
    handshake step runs in a worker thread (see _Client). close() is called
    on that loop, or from another thread when that loop no longer runs.
    """

    def __init__(
        self,
        hooks: _Hooks,
        loop: asyncio.AbstractEventLoop,
        ctx: Any,
        psk_cb_handle: Any,
    ) -> None:
        self.hooks = hooks
        self.loop = loop
        self.lib = hooks.lib
        self.ctx = ctx
        self.psk_cb_handle = psk_cb_handle
        self.endpoint: _Endpoint | None = None
        # Set when the start that made this has its endpoint (or gave up), so
        # that a stop waits for that before it closes anything. Not an
        # asyncio future: a stop may come from another loop.
        self.ready: concurrent.futures.Future[None] = concurrent.futures.Future()
        self.closed = False
        self._close_lock = threading.Lock()
        # Set once close() has released everything; a start waits for it
        # before it binds the port again, from whichever loop.
        self.released: concurrent.futures.Future[None] = concurrent.futures.Future()

        self.session: _Client | None = None
        self.handshakes: dict[Address, _Client] = {}  # oldest first
        self.spare: _Client | None = None
        self._buf = ffi.new(f"unsigned char[{_READ_BUF_SIZE}]")
        self._tick: asyncio.TimerHandle | None = None
        self._sending = False
        # Made at the first handshake step (see _HANDSHAKE_WORKERS)
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        # Errors outside a send of ours, in a row (see _RECEIVE_ERRORS)
        self._errors_in_a_row = 0
        self._first_error = -math.inf

        # The listener: its rate limit, and DTLSv1_listen failures in a row
        self._listen_window = -math.inf
        self._listened = 0
        self._listened_from: dict[str, int] = {}
        self._listen_failures = 0

        # Back-off after unexpected errors (see _RETRY_FIRST)
        self._failures = 0
        self._last_failure = -math.inf
        self._resume_at = -math.inf
        self._rebind: asyncio.TimerHandle | None = None
        self._rebinding: asyncio.Task[None] | None = None

        self.unused_addr = self.lib.BIO_ADDR_new()
        if self.unused_addr == ffi.NULL:
            raise RuntimeError("BIO_ADDR_new failed")

    # --- the socket --------------------------------------------------------

    async def attach(self, sock: socket.socket) -> None:
        """Serve on ``sock``, a bound socket that this takes over."""
        endpoint = _Endpoint(self, sock)
        self.endpoint = endpoint
        try:
            await self.loop.create_datagram_endpoint(lambda: endpoint, sock=sock)
        except BaseException:
            if self.endpoint is endpoint:
                self.endpoint = None
            endpoint.close()
            raise

    def socket_failed(self, err: Exception) -> None:
        """End every client, give up the socket and bind again later: it cannot be read."""
        if self.closed or self.endpoint is None:
            return
        endpoint, self.endpoint = self.endpoint, None
        session = self.session
        if session is not None:
            _LOGGER.warning("DTLS session lost, the socket cannot be read: %s", err)
            self._end_session(session, "error")
        self._end_all_handshakes()
        endpoint.close()
        delay = self._note_failure(err, "the DTLS socket failed")
        self._rebind = self.loop.call_later(delay, self.guarded, self._start_rebind)

    def _start_rebind(self) -> None:
        self._rebind = None
        if not self.closed:
            self._rebinding = self.loop.create_task(self._bind_again())

    async def _bind_again(self) -> None:
        """Bind the port again after the socket failed; try later if that fails too."""
        try:
            sock = self.hooks.bind()
            await self.attach(sock)
        except Exception as err:  # reported, and tried again later
            if not self.closed:
                delay = self._note_failure(err, "the DTLS port cannot be bound again")
                self._rebind = self.loop.call_later(delay, self.guarded, self._start_rebind)
        else:
            _LOGGER.info("DTLS-PSK server listening again on port %d", self.hooks.port)
        finally:
            self._rebinding = None

    def error_received(self, exc: Exception) -> None:
        """Handle a failed send (the reply is lost, DTLS sends again) or receive.

        asyncio does not say which. A send of ours that fails at once is
        known (``_sending``); one that failed after waiting in the transport
        is not, so a receive error is recognised by repeating (see
        _RECEIVE_ERRORS).
        """
        if not self._sending:
            now = time.monotonic()
            if now - self._first_error > _RECEIVE_ERROR_WINDOW:
                self._first_error = now
                self._errors_in_a_row = 0
            self._errors_in_a_row += 1
            if self._errors_in_a_row >= _RECEIVE_ERRORS:
                # The datagram stays queued and the socket readable: reading
                # on would spin the event loop.
                self._errors_in_a_row = 0
                self.socket_failed(exc)
                return
        # A reply that cannot reach where a datagram says it came from (a
        # broadcast address, an unreachable one): anyone can cause that, and
        # it is about the datagram, not the server.
        _LOGGER.debug("Could not send a DTLS reply, or receive: %s", exc)

    def _send_buffer(self) -> int:
        """Return how many bytes wait in the transport to be sent."""
        endpoint = self.endpoint
        if endpoint is None or endpoint.transport is None:
            return 0
        # Every asyncio datagram transport has it; DatagramTransport's stub does not
        size: int = getattr(endpoint.transport, "get_write_buffer_size", lambda: 0)()
        return size

    def _send(self, client: _Client) -> None:
        """Send what OpenSSL wrote, as one datagram, to that client and nobody else.

        Records are self-delimiting, so several in one datagram is valid DTLS;
        a memory BIO does not keep the boundaries between OpenSSL's writes.
        """
        lib = self.lib
        pending = lib.BIO_ctrl_pending(client.wbio)
        if not pending:
            return
        out = ffi.new("unsigned char[]", pending)
        size = lib.BIO_read(client.wbio, out, pending)
        endpoint = self.endpoint
        if size <= 0 or client.address is None or endpoint is None or endpoint.transport is None:
            return
        transport = endpoint.transport
        if transport.is_closing() or self._send_buffer() > _MAX_SEND_BUFFER:
            return
        self._sending = True
        try:
            transport.sendto(bytes(ffi.buffer(out, size)), client.address)
        except RuntimeError:
            # On a closed loop, a send that would have to wait cannot be
            # queued: lost, as any datagram may be
            _LOGGER.debug("Could not send a DTLS reply: the event loop is closed")
        finally:
            self._sending = False

    # --- what comes in -----------------------------------------------------

    def received(self, data: bytes, addr: Address) -> None:
        """Hand one datagram to its sender's client, or to the listener.

        Nothing raised here may reach the transport; an unexpected error
        makes the server drop what it receives for a while instead.
        """
        self._errors_in_a_row = 0
        if self.closed or time.monotonic() < self._resume_at:
            return
        try:
            self._receive(data, addr)
        except Exception as err:
            self._failed(err)

    def _receive(self, data: bytes, addr: Address) -> None:
        if not data or addr[1] == 0:
            return  # never DTLS; nowhere to answer
        data = data[:_MAX_DATAGRAM]
        session = self.session
        if session is not None:
            # During a session only the client's datagrams reach OpenSSL.
            if addr == session.address:
                self._give(session, data)
                self._read(session)
            return
        client = self.handshakes.get(addr)
        if client is None:
            self._listen(data, addr)
        elif client.busy:
            client.queued.append(data)
        else:
            self._give(client, data)
            self._step(client)

    def _give(self, client: _Client, data: bytes) -> None:
        """Make ``data`` the one datagram OpenSSL reads next."""
        # Whatever OpenSSL left of the previous one is not part of this one
        self.lib.BIO_ctrl(client.rbio, BIO_CTRL_RESET, 0, ffi.NULL)
        if self.lib.BIO_write(client.rbio, data, len(data)) != len(data):
            raise RuntimeError(f"BIO_write failed: {get_error_string()}")
        self.lib.ERR_clear_error()  # SSL_get_error() needs an empty queue

    def _may_listen(self, data: bytes, addr: Address) -> bool:
        """Whether a datagram from an unknown address goes to the cookie exchange.

        Only what looks like a ClientHello (a handshake record holding a
        ClientHello: content type 22, handshake type 1), and within the rate
        limit (see _LISTEN_RATE). Anything else would be dropped by
        DTLSv1_listen anyway.
        """
        if len(data) < 14 or data[0] != 22 or data[13] != 1:
            return False
        now = time.monotonic()
        if now - self._listen_window >= 1.0:
            self._listen_window = now
            self._listened = 0
            self._listened_from.clear()
        host = addr[0]
        from_there = self._listened_from.get(host, 0)
        if self._listened >= _LISTEN_RATE or from_there >= _LISTEN_RATE_PER_ADDRESS:
            return False
        self._listened += 1
        self._listened_from[host] = from_there + 1
        return True

    def _listen(self, data: bytes, addr: Address) -> None:
        """Answer a ClientHello from an address that has no client yet."""
        if not self._may_listen(data, addr):
            return
        if self.spare is None:
            self.spare = _Client(self.lib, self.ctx, self.psk_cb_handle)
        spare = self.spare
        # For the cookie callbacks, and where any answer goes: the sender of
        # this datagram, and nowhere else.
        spare.address, spare.peer = addr, _peer_bytes(addr)
        self._give(spare, data)
        ret = self.lib.DTLSv1_listen(spare.ssl, self.unused_addr)
        self._send(spare)  # the HelloVerifyRequest, if there is one
        if ret == 0:
            # Nothing usable yet. A first ClientHello (answered with the
            # cookie), a stale or malformed datagram: wait for the next one.
            self._listen_failures = 0
            return
        if ret < 0:
            err = self.lib.SSL_get_error(spare.ssl, ret)
            reason = get_error_string()
            # That ClientHello could not be handled (a cookie callback
            # failed): drop it. Not worth more than a debug line, unless it
            # never stops.
            self._listen_failures += 1
            if self._listen_failures >= _MAX_LISTEN_FAILURES:
                self._listen_failures = 0
                raise RuntimeError(f"DTLSv1_listen keeps failing (ret={ret}, err={err}): {reason}")
            _LOGGER.debug("Dropped a DTLS ClientHello (ret=%d, err=%d): %s", ret, err, reason)
            return

        # It passed the cookie exchange: the spare is this client's now.
        self._listen_failures = 0
        self.spare = None
        _LOGGER.debug("DTLS ClientHello from %s, performing handshake...", _peer_text(spare.peer))
        if len(self.handshakes) >= _MAX_HANDSHAKES:
            oldest = next(iter(self.handshakes.values()))
            self._fail_handshake(oldest, f"given up for a newer one ({_MAX_HANDSHAKES} open)")
        self.handshakes[addr] = spare
        limit = min(self.hooks.read_timeout, _HANDSHAKE_TIMEOUT)
        spare.deadline = self.loop.call_later(limit, self.guarded, self._timed_out, spare)
        self._arm_tick()
        # DTLSv1_listen kept the ClientHello for the handshake to start from
        self.lib.BIO_ctrl(spare.rbio, BIO_CTRL_RESET, 0, ffi.NULL)
        self._step(spare)

    # --- the handshake -----------------------------------------------------

    def _step(self, client: _Client) -> None:
        """Run one step of a handshake (SSL_do_handshake) in a worker thread.

        OpenSSL calls psk_callback from inside it, and nothing says that
        returns at once: off the loop, a slow one delays its own client only.
        """
        client.busy = True
        with client.lock:
            client.running = True
        if self._executor is None:
            self._executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=_HANDSHAKE_WORKERS, thread_name_prefix="dtls-psk-handshake"
            )
        try:
            step = self._executor.submit(self._handshake_step, client)
        except RuntimeError:  # shut down: the server is stopping
            with client.lock:
                client.running = False
            client.busy = False
            self._fail_handshake(client, "the server is stopping")
            return
        step.add_done_callback(lambda done: self._step_done(client, done))

    def _step_done(self, client: _Client, done: concurrent.futures.Future[Any]) -> None:
        """In any thread: hand a finished step back to the loop, if there still is one.

        If the loop is closed, there is nobody left to hand it to: the step
        has already freed the client, since a closed loop means a closed
        server (see _handshake_step).
        """
        with contextlib.suppress(RuntimeError):
            self.loop.call_soon_threadsafe(self.guarded, self._after_step, client, done)

    def _handshake_step(self, client: _Client) -> tuple[int, int, str] | None:
        """In a worker thread: one SSL_do_handshake. The error queue is per thread: read here."""
        lib = self.lib
        with client.lock:
            ended = client.ended
        try:
            if ended:
                # Ended while the step waited for a worker (the server
                # stopped, say): do not call into OpenSSL, nor psk_callback
                ret, err, detail = 0, 0, ""
            else:
                lib.ERR_clear_error()
                ret = lib.SSL_do_handshake(client.ssl)
                err = lib.SSL_get_error(client.ssl, ret)
                detail = "" if ret == 1 or err == SSL_ERROR_WANT_READ else get_error_string()
                lib.ERR_clear_error()
        finally:
            with client.lock:
                client.running = False
                ended = client.ended
            if ended:
                # Ended while this ran; nobody on the loop will touch it
                # again, and its loop may even be gone.
                client.free()
        return None if ended else (ret, err, detail)

    def _after_step(self, client: _Client, done: concurrent.futures.Future[Any]) -> None:
        """Back on the loop: send what the step wrote, then go on, finish or fail."""
        if client.ended or self.closed:
            return
        client.busy = False
        if done.cancelled():
            # The step was dropped before it ran: nobody holds the client
            with client.lock:
                client.running = False
            self._fail_handshake(client, "the handshake step was cancelled")
            return
        result = done.result()
        if result is None:
            return
        ret, err, detail = result
        self._send(client)
        if ret == 1:
            self._start_session(client)
        elif err == SSL_ERROR_WANT_READ:
            if client.queued:
                self._give(client, client.queued.popleft())
                self._step(client)
        else:
            # Unknown identity, no cipher in common...
            refusal = client.psk_refusal
            self._fail_handshake(client, refusal or f"{detail} (ret={ret}, err={err})")

    def _timed_out(self, client: _Client) -> None:
        client.deadline = None
        if not client.ended and not client.in_session:
            # DTLS drops a record that does not authenticate without a word,
            # so a client with the wrong key ends up here too
            self._fail_handshake(
                client, "no valid answer in time (a wrong key, or the client went away)"
            )

    def _arm_tick(self) -> None:
        if self._tick is None and self.handshakes and not self.closed:
            self._tick = self.loop.call_later(_HANDSHAKE_TICK, self.guarded, self._on_tick)

    def _on_tick(self) -> None:
        """DTLSv1_handle_timeout() for each open handshake: send its last flight again if due.

        It reads nothing and does not call psk_callback, so it runs on the loop.
        """
        self._tick = None
        for client in list(self.handshakes.values()):
            if client.busy or client.ended:
                continue
            self.lib.ERR_clear_error()
            if self.lib.SSL_ctrl(client.ssl, DTLS_CTRL_HANDLE_TIMEOUT, 0, ffi.NULL) < 0:
                self._fail_handshake(client, f"gave up resending: {get_error_string()}")
                continue
            self._send(client)
        self._arm_tick()

    def _fail_handshake(self, client: _Client, reason: str) -> None:
        if client.address is not None:
            self.handshakes.pop(client.address, None)
        assert client.peer is not None
        self.hooks.handshake_failed(client.peer, reason)
        client.end()

    def _end_all_handshakes(self) -> None:
        for client in list(self.handshakes.values()):
            client.end()
        self.handshakes.clear()

    # --- the session -------------------------------------------------------

    def _start_session(self, client: _Client) -> None:
        """Give the session to a client whose handshake is complete; drop the others."""
        assert client.address is not None
        self.handshakes.pop(client.address, None)
        for other in list(self.handshakes.values()):
            assert other.peer is not None
            _LOGGER.debug(
                "DTLS handshake with %s dropped: another client's session started",
                _peer_text(other.peer),
            )
        self._end_all_handshakes()
        if client.deadline is not None:
            client.deadline.cancel()
        _LOGGER.info("DTLS handshake complete, streaming active")
        client.in_session = True
        self.session = client
        client.last_frame = self.loop.time()
        client.deadline = self.loop.call_at(
            client.last_frame + self.hooks.read_timeout, self.guarded, self._idle, client
        )
        # The datagram that completed the handshake may hold a first frame,
        # and the client may have sent more while the last step ran
        self._read(client)
        while client.queued and self.session is client:
            self._give(client, client.queued.popleft())
            self._read(client)

    def _read(self, client: _Client) -> None:
        """Deliver every frame in the datagram OpenSSL has."""
        lib = self.lib
        lib.ERR_clear_error()
        for _ in range(_MAX_RECORDS):
            ret = lib.SSL_read(client.ssl, self._buf, _READ_BUF_SIZE)
            if ret > 0:
                client.last_frame = self.loop.time()
                self.loop.call_soon(self.hooks.frame, bytes(ffi.buffer(self._buf, ret)))
                lib.ERR_clear_error()
                continue
            err = lib.SSL_get_error(client.ssl, ret)
            if ret == 0 and err == SSL_ERROR_SYSCALL and lib.ERR_peek_error() == 0:
                # An application record with nothing in it. OpenSSL 3.0 and
                # 3.1 report it like this; later versions drop it themselves.
                # Not a frame and not a failure: on to the next record.
                continue
            if err == SSL_ERROR_ZERO_RETURN:
                _LOGGER.info("DTLS client disconnected cleanly")
                self._end_session(client, "closed")
            elif err != SSL_ERROR_WANT_READ:
                _LOGGER.warning("SSL_read error (ret=%d, err=%d): %s", ret, err, get_error_string())
                self._end_session(client, "error")
            else:
                self._send(client)  # anything OpenSSL had to answer
            return

    def _idle(self, client: _Client) -> None:
        """End the session after read_timeout without a frame, or wait for the rest of it.

        A datagram that holds no frame (a retransmission, a record that does
        not authenticate) does not count as activity.
        """
        client.deadline = None
        if self.session is not client:
            return
        read_timeout = self.hooks.read_timeout
        due = client.last_frame + read_timeout
        if self.loop.time() >= due:
            _LOGGER.info("No DTLS data for %.1fs, ending session", read_timeout)
            self._end_session(client, "idle")
        else:
            client.deadline = self.loop.call_at(due, self.guarded, self._idle, client)

    def abort_session(self) -> None:
        session = self.session
        if session is not None:
            _LOGGER.info("DTLS session aborted")
            self._end_session(session, "aborted")

    def _end_session(self, client: _Client, reason: str | None) -> None:
        """Say goodbye (close_notify), free the client, and report why, unless stopping."""
        if self.session is client:
            self.session = None
        client.in_session = False
        try:
            self.lib.ERR_clear_error()
            self.lib.SSL_shutdown(client.ssl)  # close_notify to the client; it only writes
            self.lib.ERR_clear_error()
            self._send(client)
        finally:
            client.end()
        if reason is None:
            return
        _LOGGER.info("DTLS streaming session ended (%s)", reason)
        # Not from in here: a callback must not be able to re-enter the server
        self.loop.call_soon(self.hooks.session_end, reason)

    # --- errors ------------------------------------------------------------

    def guarded(self, function: Callable[..., None], *args: Any) -> None:
        """Run a timer or a step's callback; an unexpected error must not escape to the loop."""
        if self.closed:
            return
        try:
            function(*args)
        except Exception as err:
            self._failed(err)

    def _failed(self, err: Exception) -> None:
        """Something unexpected went wrong: report it, then drop datagrams for a while."""
        delay = self._note_failure(err, "Unexpected error in DTLS server")
        self._resume_at = time.monotonic() + delay

    def _note_failure(self, err: BaseException, what: str) -> float:
        """Log one failure in a row (a traceback the first time) and return how long to wait."""
        now = time.monotonic()
        if now - self._last_failure > 2 * _RETRY_MAX:
            self._failures = 0  # it had been working: not the same trouble
        self._last_failure = now
        self._failures += 1
        delay: float = min(_RETRY_FIRST * 2 ** min(self._failures - 1, 16), _RETRY_MAX)
        if self._failures == 1:
            _LOGGER.error("%s; trying again in %.1f s", what, delay, exc_info=err)
        else:
            _LOGGER.error(
                "DTLS server failed again (%d times in a row): %r; trying again in %.1f s",
                self._failures,
                err,
                delay,
            )
        return delay

    # --- the end -----------------------------------------------------------

    def close(self) -> None:
        """End every client without a callback, close the socket and free the SSL_CTX.

        On the serving loop, or from elsewhere once that loop no longer runs.
        The port is free on return. A handshake step still in a worker keeps
        its SSL object, which keeps the SSL_CTX alive, and frees it when it
        returns.
        """
        with self._close_lock:
            if self.closed:
                return
            self.closed = True
        for handle in (self._tick, self._rebind):
            if handle is not None:
                handle.cancel()
        self._tick = self._rebind = None
        if self._rebinding is not None:
            with contextlib.suppress(RuntimeError):  # its loop is closed
                self._rebinding.cancel()
        # Each step whatever the one before did: a step that raised must not
        # leave the port held or the SSL_CTX allocated for good.
        try:
            session = self.session
            if session is not None:
                self._end_session(session, None)
        except Exception:
            _LOGGER.exception("Error ending the DTLS session while stopping")
        finally:
            try:
                self._end_all_handshakes()
                if self.spare is not None:
                    self.spare.end()
                    self.spare = None
            finally:
                try:
                    endpoint, self.endpoint = self.endpoint, None
                    if endpoint is not None:
                        endpoint.close()
                finally:
                    if self._executor is not None:
                        # Not waiting: a step still running frees its own
                        # client, and one still queued skips OpenSSL
                        self._executor.shutdown(wait=False)
                        self._executor = None
                    self.lib.SSL_CTX_free(self.ctx)
                    self.ctx = ffi.NULL
                    self.psk_cb_handle = None
                    self.lib.BIO_ADDR_free(self.unused_addr)
                    self.unused_addr = ffi.NULL
                    self.released.set_result(None)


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

    The server currently serves one session at a time: from the moment a
    client has completed its handshake until its session ends, datagrams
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
        poll_interval: float = 1.0,  # noqa: ARG002 - a hint this implementation does not need
        cipher_list: str = "PSK-AES128-GCM-SHA256",
        session_end_callback: Callable[[str], Any] | None = None,
    ) -> None:
        self._lib = load_libssl()
        self._host = host
        self._port = port
        self._psk_callback = psk_callback
        self._frame_callback = frame_callback
        self._read_timeout = read_timeout
        self._cipher_list = cipher_list
        self._session_end_callback = session_end_callback

        self._serving: _Serving | None = None
        # Servings that an async_start() or async_stop() is ending right now
        self._ending: list[_Serving] = []
        # async_start() and async_stop() calls, counted. Either may have to
        # wait for the server to let go of another event loop; a call that
        # finds a later one has been made meanwhile leaves the field to it,
        # so the last call decides.
        self._calls = 0

        # Rate limit for the line that reports a failed handshake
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
        serving = self._serving
        if serving is not None:
            if serving.loop is loop and not serving.closed:
                if not serving.ready.done():
                    # Another async_start() is still making the endpoint:
                    # return once it has, failed or not, like that call
                    with contextlib.suppress(Exception):
                        await asyncio.wrap_future(serving.ready)
                    if self._serving is not serving and self._calls == call:
                        raise RuntimeError("the DTLS server could not be started")
                return
            # Left over from another event loop (closed without async_stop(),
            # or just not this one): end it and start afresh here.
            self._serving = None
            await self._end(serving)
            if self._calls != call:
                # A later async_stop() or async_start() was made meanwhile:
                # it decides whether the server runs.
                return
        # Another call may still be ending one, which holds the port until then
        for old in list(self._ending):
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.wrap_future(old.released), _STOP_WAIT)
            if self._calls != call:
                return

        sock = self._bind()
        try:
            ctx, psk_cb_handle = self._setup_ctx()
        except BaseException:
            sock.close()
            raise
        try:
            serving = _Serving(self._hooks(), loop, ctx, psk_cb_handle)
        except BaseException:
            self._lib.SSL_CTX_free(ctx)
            sock.close()
            raise
        self._serving = serving
        try:
            await serving.attach(sock)
        except BaseException:
            if self._serving is serving:
                self._serving = None
            serving.close()
            raise
        finally:
            serving.ready.set_result(None)
        if self._serving is serving:
            _LOGGER.info("DTLS-PSK server started on %s:%d", self._host, self._port)

    def abort_session(self) -> None:
        """End the current session promptly, if there is one.

        The session ends with reason ``"aborted"`` and the server goes back
        to waiting for a client. A no-op between sessions, so it can never
        cut short the next client's session. Call it from the event loop.
        """
        serving = self._serving
        if serving is not None and not serving.closed:
            serving.abort_session()

    @property
    def in_session(self) -> bool:
        """Whether a client has completed a handshake and its session is open."""
        serving = self._serving
        return serving is not None and serving.session is not None

    async def async_stop(self) -> None:
        """Stop serving, end any session and release the port.

        Safe to call on a server that never started or failed to start.

        The port is released before this returns. The one exception: a server
        started on an event loop that still runs in another thread, which does
        not let go of it within a few seconds; this then logs a warning and
        returns, and the port is released once that loop gets to it.
        """
        self._calls += 1
        serving = self._serving
        self._serving = None
        if serving is not None:
            await self._end(serving)
        _LOGGER.info("DTLS-PSK server stopped")

    async def _end(self, serving: _Serving) -> None:
        """Close a serving on its own loop, or directly if that loop no longer runs."""
        self._ending.append(serving)
        try:
            await self._close(serving)
        finally:
            self._ending.remove(serving)

    async def _close(self, serving: _Serving) -> None:
        if not serving.ready.done():
            # Its start is still making the endpoint: let it finish first
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.wrap_future(serving.ready), _STOP_WAIT)
        loop = asyncio.get_running_loop()
        old = serving.loop
        if old is loop or old.is_closed() or not old.is_running():
            # Nothing runs on that loop: closing from here races with nothing
            serving.close()
            return
        closed: concurrent.futures.Future[None] = concurrent.futures.Future()

        def close_there() -> None:
            try:
                serving.close()
            finally:
                closed.set_result(None)

        try:
            old.call_soon_threadsafe(close_there)
        except RuntimeError:  # closed meanwhile
            serving.close()
            return
        try:
            await asyncio.wait_for(asyncio.wrap_future(closed), _STOP_WAIT)
        except TimeoutError:
            if old.is_closed():
                serving.close()
            else:
                _LOGGER.warning(
                    "The event loop that started the DTLS server did not let go of it in "
                    "time; it will release port %d when it does",
                    self._port,
                )

    def _hooks(self) -> _Hooks:
        """Collect what a serving needs from the server: settings, callbacks, the port."""

        def frame(data: bytes) -> None:
            self._frame_callback(data)

        def session_end(reason: str) -> None:
            if self._session_end_callback is not None:
                self._session_end_callback(reason)

        return _Hooks(
            lib=self._lib,
            port=self._port,
            read_timeout=self._read_timeout,
            frame=frame,
            session_end=session_end,
            handshake_failed=self._handshake_failed,
            bind=lambda: self._bind(),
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
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        _LOGGER.debug("UDP socket bound to %s:%d", self._host, self._port)
        return sock

    def _psk_server_callback(self, ssl: Any, identity: Any, psk: Any, max_psk_len: int) -> int:
        """OpenSSL PSK callback — look up the key for a given identity.

        Runs in a worker thread, inside a handshake step. Returning 0 fails
        the handshake; the reason is left on the client for the line that
        reports it.
        """
        client = _clients.get(_key(ssl))

        def refuse(reason: str) -> int:
            if client is not None:
                client.psk_refusal = reason
            return 0

        try:
            try:
                identity_str = cast("bytes", ffi.string(identity)).decode()
            except UnicodeDecodeError:
                # Refused rather than decoded loosely: two different byte
                # strings must never look like the same identity
                return refuse("the PSK identity is not valid UTF-8")
            key = self._psk_callback(identity_str)
            if key is None:
                return refuse(f"unknown PSK identity {identity_str[:6]}…")
            if len(key) > max_psk_len:
                return refuse(f"the PSK is too long ({len(key)} > {max_psk_len} bytes)")
            ffi.memmove(psk, key, len(key))
            _LOGGER.debug("PSK provided for identity: %s…", identity_str[:6])
            return len(key)
        except Exception:
            # The application's callback failed: that one is unexpected
            _LOGGER.exception("Error in PSK callback")
            return refuse("psk_callback raised an exception")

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
