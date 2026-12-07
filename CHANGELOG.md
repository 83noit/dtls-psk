# Changelog

Notable changes, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release (0.1 to 0.2) may break
the API or change defaults; a patch release only fixes bugs.

## [Unreleased]

## [0.2.0] - 2026-12-07

The server no longer has a thread of its own: it runs on the event loop that started it, with
an asyncio datagram endpoint feeding OpenSSL through memory BIOs. The interface is unchanged.

### Changed

- Several handshakes can be open at once (8 at most; the oldest is given up for a ninth).
  Before, a client that passed the cookie exchange held the server alone until its handshake
  completed or was given up, up to 5 seconds. Sessions are still served one at a time: the
  first handshake to complete gets the session, and the others are dropped.
- `psk_callback` runs during a handshake step, in a pool of two worker threads of the
  server's own (not the event loop's default executor, so the application's other blocking
  work does not delay handshakes). A slow one delays its own client; before, it held the
  whole server. One that never returns now holds up the interpreter's exit, since Python
  waits for those threads; the old thread was a daemon thread and did not.
- `async_stop()` releases the port before it returns, even while a `psk_callback` has not
  returned. Before, it gave up after 5 seconds with a warning and the port still held.
- An event loop closed without `async_stop()` leaves the server inert: it holds the port until
  `async_stop()` or `async_start()` is called from a running loop, and asyncio then warns
  (`ResourceWarning`) that the old loop's transport was never closed. Before, the server
  logged a warning and stopped by itself at the next datagram.
- A flood of datagrams takes time on the application's event loop instead of a thread of the
  library's own.
- ClientHellos from new addresses are answered 200 times a second at most, and 10 times a
  second from any one IP address, whatever its source port; the rest are dropped, as are
  datagrams from new addresses that are not ClientHellos.
- OpenSSL is told the path takes 1200-byte datagrams. A memory BIO cannot say, and OpenSSL
  3.0 would otherwise split its last handshake flight.
- A socket that cannot be read is given up and the port bound again, after a wait that grows
  with each failure in a row. Before, the server kept the socket and retried.
- `poll_interval` is now ignored. It remains accepted, as a hint.

## [0.1.1] - 2026-12-06

Fixes for weaknesses found while reviewing 0.1.0. The interface is unchanged.

### Security

- Datagrams from an address other than the client's can no longer hold the server. Before,
  anyone able to send to the port could keep a session from ever ending as idle, and make
  `abort_session()` and `async_stop()` have no effect, with a steady stream of junk
  datagrams.
- From the cookie exchange to the end of the session, only datagrams from the client's
  address and port are processed; all others are dropped unread. Before, a datagram from any
  other address was processed as if it came from the client: a forged alert made a
  handshake in progress fail, and the server's next reply, such as the close of the session,
  went to that other address.
- The handshake cookie is now tied to the client's address and port. Before, every client got
  the same cookie, so one that had been seen once was accepted from any source address until
  the process restarted, and the cookie exchange did not show that a sender could receive at
  the address it claimed.
- A handshake is given 5 seconds at most (less if `read_timeout` is shorter). Before, a client
  that passed the cookie exchange and then stalled kept every other client out for
  `read_timeout`.

### Fixed

- `async_stop()` no longer closes the socket or frees OpenSSL state while the server's thread
  may still be using them. Before, the thread could briefly read from a file descriptor that
  the process had already reused for something else, and a stop that timed out could crash
  the process. If serving takes unusually long to stop, `async_stop()` now logs a warning and
  returns, and the port is released as soon as serving does stop.
- `async_start()` now raises `OSError` when another socket holds the port, in every case. On
  Linux it used to succeed if the other socket had set `SO_REUSEADDR` (as a second
  `DTLSPSKServer` did), and one of the two then received nothing.
- If the event loop is closed while the server is running, the server logs one warning and
  stops, instead of logging an error for every datagram.
- `async_start()` on another event loop than the one the server was started on stops the
  server and starts it again on the calling loop. Before, it did nothing, and callbacks kept
  going to the first loop, or nowhere if that loop was closed.
- Any `poll_interval` is accepted. Before, zero made a server that could not be stopped and a
  negative value failed with an error that read like a bind failure.
- A `read_timeout` shorter than `poll_interval` is honoured.
- The server no longer sets a socket receive timeout. It did so through a hand-packed C
  structure whose layout could be wrong on 32-bit Linux systems with a 64-bit `time_t`.
- A handshake that fails (wrong key, unknown PSK identity, no cipher in common, a client that
  went away) is logged as one warning that names the client and the reason, at most once
  every ten seconds, with the others at debug level. Before, each one was an error with a
  traceback. A wrong key shows up as a handshake that got no valid answer in time, because
  DTLS drops records that do not authenticate without saying so.
- A PSK identity that is not valid UTF-8 is refused without calling `psk_callback`, instead
  of raising inside the server.
- After an unexpected error the server waits before it tries again, longer each time up to 5
  seconds, instead of retrying at once in a loop that used a whole processor core and filled
  the log.
- A failed `async_start()` no longer leaks OpenSSL state when `cipher_list` has the wrong
  type.
- An application record with nothing in it is skipped. With OpenSSL 3.0 and 3.1, going by
  their source, it ended the session as `"error"`; this was not seen in practice.
- On macOS, `load_libssl()` and the constructor raise `OpenSSLUnavailable` when the only
  `libssl` found is the system's LibreSSL. Before, loading it made macOS abort the process.

### Changed

- `async_stop()` and `abort_session()` no longer wait for a timeout, on any platform: the
  server acts on them as soon as it has finished with the datagram it is handling. Before,
  they waited for the server's read to time out, up to `poll_interval` (one second by
  default).
- `poll_interval` no longer sets any timing. It remains accepted, as a hint.
- When `async_start()` and `async_stop()` calls overlap, the last one made decides whether
  the server runs, and `async_start()` waits for a stop in progress before it binds the
  port. Before, the outcome depended on timing.
- If serving does not stop (in practice, a `psk_callback` that does not return),
  `async_stop()` gives up after 5 seconds. Before, after five times `poll_interval`.
- While a client is being served, another client's ClientHello is dropped rather than left
  waiting in the socket's queue; that client gets in when it retries after the session has
  ended, as DTLS clients do.

## [0.1.0] - 2026-12-06

First release. The DTLS-PSK server of
[ha-hue-entertainment](https://github.com/83noit/ha-hue-entertainment), until now bundled
inside that integration, extracted into its own package.

### Added

- `DTLSPSKServer`: a DTLS 1.2 pre-shared-key server on the system OpenSSL 3 (cffi, ABI mode),
  with cookie exchange, `async_start()`, `async_stop()`, `abort_session()` and `in_session`.
- `OpenSSLUnavailable` and `load_libssl()`.
- Type information (`py.typed`).

### Changed

Compared with the copy bundled in the integration:

- `DTLSPSKServer` no longer takes a `loop` argument. Callbacks are delivered on the event loop
  that ran `async_start()`.
- Every argument after `port` is keyword-only.
- `async_start()` binds the UDP port itself and raises `OSError` if it cannot. Before, the
  failure was only logged and the server stayed silent.
- A failed `async_start()` leaves the server stopped, so it can be started again.
- The logger is `dtls_psk` (it was under the integration's name).

[Unreleased]: https://github.com/83noit/dtls-psk/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/83noit/dtls-psk/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/83noit/dtls-psk/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/83noit/dtls-psk/releases/tag/v0.1.0
