# dtls-psk

A DTLS 1.2 server for Python that authenticates clients with a pre-shared key (PSK), for use
from asyncio. It runs on the system's OpenSSL 3 through [cffi](https://cffi.readthedocs.io/),
with no compiled extension of its own.

- DTLS 1.2 with PSK cipher suites; `PSK-AES128-GCM-SHA256` only, by default.
- Cookie exchange (`DTLSv1_listen`) before any handshake state is kept for a client, with
  the cookie tied to the client's address and port.
- You supply a function from PSK identity to key; decrypted datagrams and the end of each
  session are delivered to your callbacks on the event loop.

It was extracted from [ha-hue-entertainment](https://github.com/83noit/ha-hue-entertainment),
a Home Assistant integration that receives a TV's Hue Entertainment stream. It is a small
library with a narrow job: see [Limitations](#limitations).

## Requirements

- Python 3.12 or later.
- OpenSSL 3's `libssl` installed on the system. It is loaded at run time with `ffi.dlopen`
  (cffi's ABI mode): on Linux as `libssl.so.3`, elsewhere wherever the dynamic loader finds
  `libssl`. Nothing is compiled at install time and no OpenSSL is bundled.
- Linux is the platform it is used on. OpenSSL 1.1 and LibreSSL are not supported.

If `libssl` is missing or is not OpenSSL 3, constructing a server raises
`OpenSSLUnavailable`. That includes macOS, whose own `libssl` is LibreSSL: put an OpenSSL 3 on
the dynamic loader's path there (this repository's development shell does).

## Install

```sh
pip install dtls-psk
```

## Usage

```python
import asyncio

from dtls_psk import DTLSPSKServer

KEYS = {"client-1": bytes.fromhex("000102030405060708090a0b0c0d0e0f")}


async def main() -> None:
    server = DTLSPSKServer(
        "127.0.0.1",
        4433,
        psk_callback=KEYS.get,  # identity -> key, or None to refuse
        frame_callback=lambda data: print("received", data),
        session_end_callback=lambda reason: print("session ended:", reason),
    )
    await server.async_start()  # raises OSError if the port cannot be bound
    try:
        await asyncio.sleep(60)
    finally:
        await server.async_stop()


asyncio.run(main())
```

Try it with OpenSSL's client; each line you type arrives as one datagram:

```sh
openssl s_client -dtls1_2 -connect 127.0.0.1:4433 \
    -psk_identity client-1 -psk 000102030405060708090a0b0c0d0e0f
```

## Interface

```python
DTLSPSKServer(
    host, port, *,
    psk_callback,                 # (identity: str) -> bytes | None
    frame_callback,               # (data: bytes) -> ignored
    read_timeout=10.0,
    poll_interval=1.0,
    cipher_list="PSK-AES128-GCM-SHA256",
    session_end_callback=None,    # (reason: str) -> ignored
)
```

| Member | What it does |
|---|---|
| `await server.async_start()` | Binds the UDP port and starts serving; callbacks come to the event loop it runs on. Raises `OSError` if the port cannot be bound (another socket holding it included), `RuntimeError` if OpenSSL rejects the configuration (such as an unknown `cipher_list`). |
| `await server.async_stop()` | Stops serving, ends any session and releases the port. |
| `server.abort_session()` | Ends the current session promptly, if there is one; the server then waits for the next client. |
| `server.in_session` | Whether a client has completed a handshake and its session is open. |

What you can rely on:

- `frame_callback` and `session_end_callback` are always called on the event loop that ran
  `async_start()`. Their return values are ignored, so pass plain functions, not coroutine
  functions.
- `psk_callback` must be a plain synchronous function that returns quickly and is safe to call
  from any thread. It is not guaranteed to run on the event loop.
- The server never interrupts a `psk_callback` that is running. One that does not return
  holds a worker thread, and Python waits for that thread when the interpreter exits: the
  exit is held up until the callback returns, and forever if it never does.
- `session_end_callback` receives `"closed"` (the client sent close_notify), `"idle"` (no
  datagram for `read_timeout` seconds), `"aborted"` (`abort_session()`) or `"error"`. It is not
  called for a session cut short by `async_stop()`.
- A handshake may take as long as `read_timeout`, and never more than 5 seconds.
- `async_stop()` and `abort_session()` act at once; neither waits for a timeout. A
  `psk_callback` that does not return holds up only the handshake it was called for.
- `poll_interval` is a tuning hint for how often the server looks at its state when nothing
  happens. An implementation may ignore it, any value is accepted, and no timing depends on
  it.
- Call `async_start()`, `async_stop()` and `abort_session()` from the event loop.
- `async_stop()` returns with the port released. The one exception is a server started on an
  event loop that runs in another thread and does not get to the stop within 5 seconds:
  `async_stop()` then logs a warning and returns, and the port is released when that loop
  gets to it.
- If the event loop is closed without `async_stop()`, the server can do nothing more: it
  holds the port until `async_stop()` or `async_start()` is called from a running loop. That
  call releases the port, and asyncio then warns (a `ResourceWarning`, silent by default)
  that the closed loop's transport was never closed.
- `async_start()` on a server that is already running on the calling event loop does
  nothing. On another event loop it stops the server and starts it again there, so that
  callbacks come to the calling loop.
- When `async_start()` and `async_stop()` calls overlap, because one is still waiting for the
  server to stop when the next is made, the last one made decides whether the server runs.
  An `async_start()` waits for a stop in progress before it binds the port. An
  `async_start()` that a later call has overtaken returns without starting anything and
  without an error.
- A handshake that fails is an ordinary event, not an error: it is logged as one warning with
  the client's address and the reason, at most once every ten seconds.

The package also exports `OpenSSLUnavailable` (a `RuntimeError`) and `load_libssl()`, which
loads `libssl` ahead of time so that an application can report a missing library before it
builds a server. `load_libssl()` blocks while the library loads, so call it from an executor;
treat its return value as opaque. Everything not listed in `dtls_psk.__all__` is internal.

Logging goes to the `dtls_psk` logger. PSK identities are logged truncated; keys are never
logged.

## Design

There is no thread of the library's own. `async_start()` binds the socket and hands it to an
asyncio datagram endpoint on the calling loop. OpenSSL never touches the socket: each client
has its own `SSL` object with two memory BIOs. Each datagram is written into the read BIO,
and whatever OpenSSL writes into the write BIO is sent, as one datagram, to that client's
address and nowhere else. The DTLS timers (resending a lost flight, the handshake limit, the
idle timeout) are event loop timers.

OpenSSL calls `psk_callback` in the middle of a handshake, and a callback cannot be
suspended. So each handshake step (`SSL_do_handshake`) runs in a small pool of the server's
own (two worker threads, made at the first handshake and shut down with the server), one
step at a time per client, and the client's datagrams wait meanwhile (8 at most). A slow
`psk_callback` delays its own client; it is not the event loop's default executor, so the
application's other blocking work does not delay handshakes. Everything else (the
cookie exchange, resending, reading a session's records) runs on the loop, and
`frame_callback` and `session_end_callback` are scheduled there with `call_soon`.

One UDP socket serves the cookie exchange, the handshakes and the session, and it is not
connected to a client, so anyone can send to it. What reaches OpenSSL:

- While no session is open, a datagram from an address with a handshake in progress goes
  to that handshake; any other non-empty datagram goes to the cookie exchange, and its
  answer goes to its sender. Several handshakes can be open at once (8 at most); the first
  to complete gets the session, and the others are dropped.
- While a session is open, only datagrams from that client's address and port reach
  OpenSSL. Everything else is dropped unread.

`async_stop()` ends any session (with a close_notify), closes the socket and frees the
OpenSSL state on the loop before it returns. A handshake step still running in the pool
keeps its own `SSL` object and frees it when it returns; one still waiting for a worker
never calls into OpenSSL.

## Limitations

- **Server only.** There is no client.
- **One session at a time.** From the moment a client has completed its handshake until its
  session ends (or you call `abort_session()`), datagrams from other addresses are dropped.
  Another client is served when it retries after that. This is how it works today, not a
  guarantee.
- **At most 8 handshakes at once.** Passing the cookie exchange needs no key. Each
  handshake is given up after `read_timeout`, or after 5 seconds if that is shorter, and
  when a ninth starts, the oldest is given up. A host that keeps starting handshakes from
  several of its own addresses and never finishes them can push a real client's handshake
  out; the client then has to start again.
- **A forged source address is not filtered.** Datagrams are told apart by their source
  address and port. Someone who can forge the client's (on the same network segment, or on
  the path) reaches OpenSSL as if they were the client. In a session that achieves nothing:
  records that do not authenticate are dropped and do not count as activity. During a
  handshake, before there are keys, a forged alert or handshake message can make it fail, as
  with any DTLS server.
- **A flood slows your event loop and can crowd clients out.** Every datagram is received
  and looked at in Python, on the event loop: a few microseconds each, between your other
  callbacks. A flood cannot keep the server from stopping or from ending a session, but it
  takes loop time while it lasts, and once the socket's receive buffer is full the operating
  system drops datagrams, a client's among them. Datagrams from new addresses that are not
  ClientHellos are dropped unread. ClientHellos from new addresses are answered 200 times a
  second at most, and 10 times a second from any one IP address, whatever its source port;
  under a flood of them, from many addresses or forged ones, a new client may have to retry.
- **Same address for the whole handshake.** The cookie is tied to the client's address and
  port, so a client whose source address or port changes between its first and second
  ClientHello has to start again. Standard clients send both from one socket.
- **A client that starts over from the same address and port** while its session is still
  open is not given a new handshake until that session ends (as idle, or through
  `abort_session()`). This case is not covered by the tests.
- **PSK only.** No certificates.
- **Receive only.** Decrypted datagrams are delivered to you; there is no method to send
  application data to the client.
- **IPv4 only**, one UDP port per server.
- **DTLS 1.2 in practice.** The default cipher list allows one DTLS 1.2 suite.
- At most 16397 bytes of a datagram are given to OpenSSL, as much as it reads at a time; the
  rest is cut off.
- Datagrams are read into a 4096-byte buffer. It was written for small frames; larger
  datagrams are untested.

## Why not another library?

As of December 2026 there is no other DTLS PSK server for asyncio on PyPI that I could find:

- [pydtls](https://github.com/rbit/pydtls) (`Dtls` on PyPI) was last released in 2017 and has
  no PSK support.
- [python-mbedtls](https://github.com/Synss/python-mbedtls) does DTLS, but its repository is
  archived and its API is synchronous.
- [sslpsk3](https://pypi.org/project/sslpsk3/) adds PSK to the standard `ssl` module, which is
  TLS over TCP, not DTLS.
- [pyOpenSSL](https://github.com/pyca/pyopenssl) offers DTLS but has no PSK callbacks, and
  [aiortc](https://github.com/aiortc/aiortc) builds its DTLS on certificates, for WebRTC.

## Development

With [Nix](https://nixos.org/), `nix develop` gives a shell with uv, Python 3.13 and OpenSSL 3.
Without it, you need [uv](https://docs.astral.sh/uv/) and an OpenSSL 3 (both `libssl` and the
`openssl` command, which the tests use as the DTLS client).

```sh
uv sync --group dev
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```

Tests that need OpenSSL 3 are skipped, with the reason, where it is not available.

## Licence

MIT. See [LICENSE](LICENSE).
