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
- `session_end_callback` receives `"closed"` (the client sent close_notify), `"idle"` (no
  datagram for `read_timeout` seconds), `"aborted"` (`abort_session()`) or `"error"`. It is not
  called for a session cut short by `async_stop()`.
- A handshake may take as long as `read_timeout`, and never more than 5 seconds.
- `async_stop()` and `abort_session()` do not wait for a timeout: the server acts on them as
  soon as it has finished with the datagram it is handling. The one thing that can delay
  them is a `psk_callback` that does not return.
- `poll_interval` is a tuning hint for how often the server looks at its state when nothing
  happens. An implementation may ignore it, any value is accepted, and no timing depends on
  it.
- Call `async_start()`, `async_stop()` and `abort_session()` from the event loop.
- `async_stop()` normally returns with the port released. If serving takes unusually long to
  stop (in practice, a `psk_callback` that does not return), it logs a warning and returns
  after a short wait; the port is released when serving does stop, and until then
  `async_start()` on that port raises `OSError`.
- If the event loop is closed without `async_stop()`, the server logs a warning and stops by
  itself at the next datagram it would have delivered.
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

`async_start()` binds the socket, then starts one dedicated thread that does all the DTLS
work. Your `frame_callback` and `session_end_callback` are handed to the event loop with
`call_soon_threadsafe`, so they run on the loop like any other callback. Nothing in the
library blocks the event loop: `async_stop()` waits for the thread through an executor.

The thread never sleeps inside OpenSSL, and OpenSSL never reads the socket. The socket is
non-blocking: the thread waits in `select()` for a datagram, for a wake-up from the event loop
side (a socket pair), or for its next deadline (idle timeout, handshake limit). It receives
each datagram itself, decides whether OpenSSL should see it, and if so hands OpenSSL that one
datagram, through a memory BIO, and gets control back. Between any two datagrams it looks at
its flags and deadlines, however fast datagrams arrive and whatever they contain.

One UDP socket serves the cookie exchange, the handshake and the session, and it is not
connected to the client, so anyone can send to it. What the thread lets through:

- While no client is being served, every datagram that is not empty goes to OpenSSL's
  cookie exchange, and the answer goes to its sender.
- From the moment a client has passed the cookie exchange until its session ends, only
  datagrams from that client's address and port go to OpenSSL. Everything else is dropped
  unread.

OpenSSL writes to the socket directly, through a datagram BIO. Only the thread sets where
that BIO sends: to the sender of the ClientHello being answered, and from then on to the
client of the session.

The thread alone uses the socket and the OpenSSL context, and it alone releases them, when it
exits: stopping only signals it and waits.

The consequences are worth knowing:

- `psk_callback` is called by OpenSSL in the middle of the handshake, so it runs on that
  thread, not on the loop. While it runs, nothing else does: keep it quick.
- It is an asyncio-facing library, not a natively asynchronous one.

A thread-free implementation (an asyncio datagram endpoint feeding OpenSSL through memory
BIOs) is planned behind the same interface. The interface above is written so that the change
needs nothing from callers, which is why it promises where callbacks run and says nothing
about threads.

## Limitations

- **Server only.** There is no client.
- **One client at a time.** From the moment a client has passed the cookie exchange until
  its session ends (or you call `abort_session()`), datagrams from other addresses are
  dropped. Another client is served when it retries after that. This is how it works today,
  not a guarantee.
- **A stalled handshake holds the server, for 5 seconds at most.** A client that passes the
  cookie exchange and then stops answering keeps other clients out until the handshake is
  given up: after `read_timeout`, or after 5 seconds if that is shorter. A client with the
  wrong key looks the same, because DTLS drops what does not authenticate without a reply.
- **Anyone who can receive at their own address can keep the server busy.** Passing the
  cookie exchange needs no key. A host that starts one handshake after another and never
  finishes them takes the server's single place 5 seconds at a time, and other clients are
  not served meanwhile. Serving one client at a time has no defence against this.
- **A forged source address is not filtered.** Datagrams are told apart by their source
  address and port. Someone who can forge the client's (on the same network segment, or on
  the path) reaches OpenSSL as if they were the client. In a session that achieves nothing:
  records that do not authenticate are dropped and do not count as activity. During a
  handshake, before there are keys, a forged alert or handshake message can make it fail, as
  with any DTLS server.
- **A flood costs processor time and can crowd clients out.** Every datagram is received and
  looked at in Python, on the one thread. A flood cannot keep the server from stopping or
  from ending a session, but it uses a core while it lasts, and once the socket's receive
  buffer is full the operating system drops datagrams, a client's among them.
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
- At most 16397 bytes of a datagram are taken off the socket, as much as OpenSSL reads at a
  time; the rest is cut off.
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
