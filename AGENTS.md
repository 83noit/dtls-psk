# AGENTS.md

Instructions for any coding agent working in this repository.

## What this is

`dtls-psk` is a small Python library: an asyncio-facing DTLS 1.2 pre-shared-key (PSK) server
on the system OpenSSL 3, through cffi in ABI mode. It was extracted from the Home Assistant
integration [ha-hue-entertainment](https://github.com/83noit/ha-hue-entertainment), its first
user, and is published on PyPI so that the integration can depend on it. `README.md` describes
the interface and the design; read it first.

## Layout

```
src/dtls_psk/
  __init__.py      # the public names: DTLSPSKServer, OpenSSLUnavailable, load_libssl
  server.py        # DTLSPSKServer, and its asyncio endpoint, clients and OpenSSL state
  _openssl.py      # cffi declarations (ABI mode), libssl loading, error strings; internal
  py.typed
tests/
  conftest.py      # free_udp_port(), skips for hosts without OpenSSL 3
  test_server.py   # lifecycle, handshake, session control, the public interface, the cdef
.github/workflows/
  ci.yaml          # lint, types, tests, build
  publish.yaml     # PyPI trusted publishing on a v* tag
```

## Rules for the code

- **The public interface is a contract.** It is what `dtls_psk.__all__` exports and what the
  `DTLSPSKServer` docstring and the README's "Interface" section promise. Do not expose
  threads, sockets, transports or OpenSSL handles, and do not promise timing tied to
  `poll_interval` (which this implementation ignores). The tests under "the public
  interface" in `tests/test_server.py` pin it; a change to it needs a changelog entry and the
  maintainer's agreement.
- **ABI-mode cffi.** No compiler checks `_openssl.py`'s declarations: each must match the
  OpenSSL 3 prototype exactly, and a wrong one crashes the process. Declare only functions
  that are called. Macros (`SSL_ERROR_*`, `SSL_OP_*`, the `*_CTRL_*` numbers) are not
  symbols: they are Python constants, each checked against the headers it names. The tests
  resolve every declared function against the real `libssl`.
- **Everything belongs to the event loop that started the server** (`_Serving` in
  `server.py`): the transport, the `SSL_CTX`, every client's `SSL` object, the timers. Only
  that loop touches them, and `_Serving.close()` runs there, or from another thread only once
  that loop no longer runs (closed, or not running).
- **The one exception is a handshake step**, `SSL_do_handshake`, which runs in the
  serving's own two-thread pool (`_HANDSHAKE_WORKERS`; not the loop's default executor,
  which the application shares) because OpenSSL calls `psk_callback` from inside it. One step at a time
  per client (`busy`); the client's datagrams queue meanwhile. A client ended while its step
  runs is freed by the worker when the step returns (`_Client.running` and `ended`, under
  `_Client.lock`), never by the loop. Each client keeps the PSK callback handle alive for that
  reason. Nothing else calls OpenSSL off the loop.
- **OpenSSL never touches the socket.** Each client has a read and a write memory BIO: each
  datagram goes into the read BIO (`_give`), and what OpenSSL writes is sent by `_send`, to
  that client's address only. Do not give OpenSSL the socket: in one call it reads until
  nothing usable is left, so it would read what is queued behind the datagram that was
  checked, from anyone.
- **Nothing raised may reach asyncio.** Datagrams, timers and step callbacks all go through
  `_Serving.received` or `_Serving.guarded`, which report an unexpected error and back off.
  A run of receive errors (`_RECEIVE_ERRORS`; asyncio does not say whether an error came from
  a send or a receive, but only a receive error repeats at once) makes the server give up the
  socket and bind again after a back-off (`socket_failed`): a datagram transport cannot pause
  reading. Close a transport with `abort()`, then the socket (`_Endpoint.close`).
- **A memory BIO is a byte stream, a socket is not.** What OpenSSL does not take with one
  read stays in the BIO and would be read as another datagram. So no more of a datagram is
  given to OpenSSL than it reads in one go (`_MAX_DATAGRAM`), and the BIO is emptied before
  each datagram (`_give`).
- **`async_start()` and `async_stop()` can overlap**, on one event loop or across two: either
  may be waiting for a serving to be closed when the other is called, and a start waits for
  every serving being closed (`_ending`) before it binds. The last call decides (`_calls`).
  Keep no asyncio lock, event or future on the server between calls: it would belong to one
  loop, and the server outlives loops (`_Serving.ready` and `released` are
  `concurrent.futures` futures for that reason).
- **Only a client's own datagrams reach its `SSL` object**, found by the sender's address;
  during a session, nothing else reaches OpenSSL at all, and empty datagrams never do.
  Replies go to the address the object was made for. Keep it that way: a datagram from
  anyone else must not be able to fail a handshake, end a session, or attract a reply.
- **The cookie and PSK callbacks find their client through `_clients`**, keyed by the
  `SSL *` they are given. Register a `_Client` before OpenSSL can call back with it, and
  remove it before `SSL_free`.
- **Do not promise more than holds** about hostile traffic. The README's Limitations name
  what is not defended against (a forged source address, a host that keeps starting
  handshakes, a flood filling the receive buffer); a change that opens or closes such a gap
  updates that list.
- **A failed handshake is an expected event**, not an error: one rate-limited warning, no
  traceback. Anyone can cause one.
- **Dependencies:** `cffi` only. No compiled extension, no bundled OpenSSL.
- **Never log a pre-shared key.** Identities are logged truncated.
- Python 3.12 is the oldest supported interpreter.

## Development

`nix develop` gives a shell with uv, Python 3.13 and OpenSSL 3 (the `openssl` command is the
DTLS client in the tests, and its `libssl` is the one the package loads). Without Nix, install
uv and an OpenSSL 3 yourself. On macOS the system `libssl` is LibreSSL and is refused.

```sh
uv sync --group dev
uv run ruff check .
uv run ruff format --check .
uv run mypy                # strict, configured in pyproject.toml
uv run pytest
uv build                   # sdist and wheel, in dist/
```

Run all of them before every commit; CI runs the same commands on Python 3.12, 3.13 and 3.14, and
the tests again on other OpenSSL 3 lines, on Ubuntu and on Alpine with Home Assistant's own
base image (the table at the top of `.github/workflows/ci.yaml`). Tests
that need OpenSSL 3 are skipped where it is missing: check that the run you rely on skipped
nothing (`DTLS_PSK_REQUIRE_OPENSSL=1` turns a missing OpenSSL into an error). The tests use
real loopback UDP sockets and timing; if you touch the receive path or the timers, run the
suite several times in a row.

`uv.lock` is tracked. Actions in the workflows are pinned to commit SHAs.

## Commits and releases

- Commit messages: `[Topic] Description`, with the topic and the first word capitalised.
  For example `[Feat] Add ...`, `[Fix] Correct ...`, `[Test] Cover ...`, `[Docs] ...`,
  `[Chore] Bump to v0.1.1`.
- Update `CHANGELOG.md` with any change a user of the library can notice.
- A release is a `v<version>` tag that matches `version` in `pyproject.toml`; pushing it runs
  `publish.yaml`. Agents do not push, tag or publish: the maintainer does.

## This is a public repository

Everything committed here is published. So:

- No AI or tool attribution anywhere: no model name or hashtag, no `Co-Authored-By` trailer,
  no "generated with" line, in commits, tags, release notes, pull requests or files.
- Commits and tags are made and signed with the maintainer's GitHub identity, taken from the
  maintainer's own git configuration and set in the repository-local configuration before the
  first commit. Never type an identity by hand or copy one from a log. Check the author, the
  committer and the signature of what is about to be pushed.
- Nothing private in tracked files: no real names beyond the licence's holder line, no
  personal email addresses, no absolute paths from anyone's machine, no private IP addresses
  or hostnames, no secrets. Use documentation addresses (such as `192.0.2.1`) and loopback in
  examples and tests.

## Notes

Project notes are not in this repository. They live at the workspace level, in
`../notes/_agents/` (start at `index.md`), shared with the Home Assistant integration's
repository, `../ha-hue-entertainment/`. The `notes` folder is never committed.
