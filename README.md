# dtls-psk

A DTLS 1.2 server for Python that authenticates clients with a pre-shared key (PSK), for use
from asyncio. It runs on the system's OpenSSL 3 through [cffi](https://cffi.readthedocs.io/),
with no compiled extension of its own.

- DTLS 1.2 with PSK cipher suites; `PSK-AES128-GCM-SHA256` only, by default.
- Cookie exchange (`DTLSv1_listen`) before any handshake state is kept for a client.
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
`OpenSSLUnavailable`. One exception, on macOS: the system `libssl` is LibreSSL, and macOS
aborts a process that loads it instead of returning an error. There, put an OpenSSL 3 on the
loader's path first (this repository's development shell does).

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
| `await server.async_start()` | Binds the UDP port and starts serving. Raises `OSError` if the port cannot be bound, `RuntimeError` if OpenSSL rejects the configuration (such as an unknown `cipher_list`). |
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
- `read_timeout` also bounds how long a handshake may take.
- `poll_interval` is a tuning hint for how quickly the server notices `async_stop()` and
  `abort_session()`. An implementation may ignore it.
- Call `async_start()`, `async_stop()` and `abort_session()` from the event loop.

The package also exports `OpenSSLUnavailable` (a `RuntimeError`) and `load_libssl()`, which
loads `libssl` ahead of time so that an application can report a missing library before it
builds a server. `load_libssl()` blocks while the library loads, so call it from an executor;
treat its return value as opaque. Everything not listed in `dtls_psk.__all__` is internal.

Logging goes to the `dtls_psk` logger. PSK identities are logged truncated; keys are never
logged.

## Design

OpenSSL's DTLS calls block, and this version uses them that way. `async_start()` binds the
socket, then starts one dedicated thread that waits for a client, runs the handshake and reads
datagrams. Your `frame_callback` and `session_end_callback` are handed to the event loop with
`call_soon_threadsafe`, so they run on the loop like any other callback. Nothing in the
library blocks the event loop: `async_stop()` waits for the thread through an executor.

The consequences are worth knowing:

- `psk_callback` is called by OpenSSL in the middle of the handshake, so it runs on that
  thread, not on the loop.
- Stopping and aborting take effect when the blocking read next wakes up, at most
  `poll_interval` later.
- It is an asyncio-facing library, not a natively asynchronous one.

A thread-free implementation (an asyncio datagram endpoint feeding OpenSSL through memory
BIOs) is planned behind the same interface. The interface above is written so that the change
needs nothing from callers, which is why it promises where callbacks run and says nothing
about threads.

## Limitations

- **Server only.** There is no client.
- **One client at a time.** While a session is open, another client's handshake waits until
  that session ends (or you call `abort_session()`). This is how it works today, not a
  guarantee.
- **PSK only.** No certificates.
- **Receive only.** Decrypted datagrams are delivered to you; there is no method to send
  application data to the client.
- **IPv4 only**, one UDP port per server.
- **DTLS 1.2 in practice.** The default cipher list allows one DTLS 1.2 suite.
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
